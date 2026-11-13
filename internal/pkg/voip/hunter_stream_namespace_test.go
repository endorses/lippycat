//go:build hunter || all

package voip

import (
	"strings"
	"sync"
	"testing"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type hunterNamespaceMessages struct {
	mu       sync.Mutex
	messages []string
}

func (h *hunterNamespaceMessages) HandleSIPMessage(message []byte, _, _, _ string, _, _ gopacket.Flow) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.messages = append(h.messages, string(message))
	return true
}

func TestHunterTCPFileNamespacesSeparateActualSIPReassembly(t *testing.T) {
	for _, changed := range []string{"same file", "path", "duplicate argument", "section", "interface"} {
		t.Run(changed, func(t *testing.T) {
			message := []byte("INVITE sip:b@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: original-file-call\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
			cut := len(message) / 2
			first := provenanceTestTCPPacket(t, 1, message[:cut])
			second := provenanceTestTCPPacket(t, uint32(1+cut), message[cut:])
			facts := second.ObservationScope.Facts()
			switch changed {
			case "path":
				facts.InputFile = "other.pcapng"
			case "duplicate argument":
				facts.FileArgumentIndex++
			case "section":
				facts.FileSectionID++
			case "interface":
				facts.FileInterfaceID++
			}
			var err error
			second.ObservationScope, err = observationscope.New(facts)
			require.NoError(t, err)
			second.SourcePath, second.Provenance.SourcePath = facts.InputFile, facts.InputFile
			second.SourceIndex, second.Provenance.SourceIndex = facts.FileArgumentIndex, facts.FileArgumentIndex
			second.SourceInterfaceID, second.Provenance.Context.InterfaceID = facts.FileInterfaceID, facts.FileInterfaceID
			second.Provenance.Context.SectionID = facts.FileSectionID
			original := second.ObservationScope
			owner := sipretention.New(0, 0)
			cfg := DefaultConfig()
			cfg.SIPRetention = owner
			cfg.MaxStreams = 2
			handler := &hunterNamespaceMessages{}
			factory := NewReplaySipStreamFactoryWithConfig(t.Context(), handler, *cfg, nil)
			engine := pipeline.NewReassemblyEngine(factory, pipeline.DefaultReassemblyConfig())
			t.Cleanup(func() { require.NoError(t, engine.Close()) })
			processor := &VoIPPacketProcessor{assembler: engine}
			require.False(t, processor.ProcessPacket(first))
			require.False(t, processor.ProcessPacket(second))
			require.NoError(t, engine.Close())
			require.Equal(t, original, second.ObservationScope)
			if changed == "same file" {
				require.Equal(t, []string{string(message)}, handler.messages)
			} else {
				require.Empty(t, handler.messages, "different physical files cannot contribute bytes to one SIP message")
			}
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}

func TestHunterTCPCheckedNamespaceRejectsMalformedFileFactsAndPreservesUnknown(t *testing.T) {
	for _, source := range []pipeline.SourceProvenance{
		{Kind: pipeline.SourcePCAPReplay},
		{Kind: pipeline.SourcePCAPReplay, InputFile: strings.Repeat("x", observationscope.MaxIdentifierBytes+1)},
	} {
		_, err := newHunterAssemblyContext(gopacket.CaptureInfo{}, source)
		require.ErrorIs(t, err, observationscope.ErrInvalidScope)
	}
	// The bool processing boundary must refuse before any native connection
	// is created, preserving the caller's packet and supplied provenance.
	invalid := provenanceTestTCPPacket(t, 1, []byte("INVITE"))
	invalid.ObservationScope = observationscope.Scope{}
	invalid.Provenance = nil
	invalid.SourcePath = strings.Repeat("x", observationscope.MaxIdentifierBytes+1)
	before := append([]byte(nil), invalid.Packet.Data()...)
	factory := &hunterProvenanceFactory{}
	engine := pipeline.NewReassemblyEngine(factory, pipeline.DefaultReassemblyConfig())
	processor := &VoIPPacketProcessor{assembler: engine}
	require.False(t, processor.ProcessPacket(invalid))
	require.Empty(t, factory.sources)
	require.Equal(t, before, invalid.Packet.Data())
	require.NoError(t, engine.Close())
	live, err := newHunterAssemblyContext(gopacket.CaptureInfo{}, pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture})
	require.NoError(t, err)
	require.Empty(t, live.ReassemblyNamespace())
	unknown, err := newHunterAssemblyContext(gopacket.CaptureInfo{}, pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, InputFile: "file.pcap"})
	require.NoError(t, err)
	scope, err := observationscope.New(observationscope.Facts{InputFile: "file.pcap", FileArgumentIndexKnown: true})
	require.NoError(t, err)
	zero, err := newHunterAssemblyContext(gopacket.CaptureInfo{}, pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, InputFile: "file.pcap", ObservationScope: scope})
	require.NoError(t, err)
	require.NotEqual(t, unknown.ReassemblyNamespace(), zero.ReassemblyNamespace())
}

type hunterPlainAssemblyContext struct{ info gopacket.CaptureInfo }

func (c hunterPlainAssemblyContext) GetCaptureInfo() gopacket.CaptureInfo { return c.info }

func TestHunterTCPNamespacePageMetadataUsesExistingSharedCredit(t *testing.T) {
	const pages = 2
	context := hunterAssemblyContext{namespace: strings.Repeat("file-namespace/", 200)}
	payload, metadata, ok := pageSIPCosts(pages, context)
	require.True(t, ok)
	plainPayload, plainMetadata, ok := pageSIPCosts(pages, hunterPlainAssemblyContext{})
	require.True(t, ok)
	require.Equal(t, plainPayload, payload)
	require.Equal(t, plainMetadata+pages*(uint64(unsafe.Sizeof(""))+uint64(len(context.namespace))), metadata)
	owner := sipretention.New(payload, metadata)
	retention := sipPageRetention{owner: owner}
	require.True(t, retention.ReservePages(pages, context))
	require.Equal(t, metadata, owner.Snapshot().MetadataBytes)
	retention.ReleasePages(pages, context)
	require.Zero(t, owner.Snapshot().MetadataBytes)
	require.Zero(t, owner.Snapshot().PayloadBytes)
	refused := sipPageRetention{owner: sipretention.New(payload, metadata-1)}
	require.False(t, refused.ReservePages(pages, context))
	require.Zero(t, refused.owner.Snapshot().MetadataBytes)
	require.Zero(t, refused.owner.Snapshot().PayloadBytes)
}
