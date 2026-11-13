//go:build hunter || all

package voip

import (
	"net/netip"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/stretchr/testify/require"
)

func TestHunterLivePhysicalNamespacesSeparateActualSIPReassembly(t *testing.T) {
	for _, changed := range []string{"same", "interface", "index", "session", "epoch", "domain", "vlan", "tunnel"} {
		t.Run(changed, func(t *testing.T) {
			message := []byte("INVITE sip:b@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: live-call\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
			cut := len(message) / 2
			first := provenanceTestTCPPacket(t, 1, message[:cut])
			second := provenanceTestTCPPacket(t, uint32(cut+1), message[cut:])
			base := observationscope.Facts{NodeID: "node", CaptureEpoch: "activation", ProducerSessionID: "session", InterfaceName: "eth0", InterfaceIndexKnown: true, ObservationDomainKnown: true, EncapsulationKnown: true}
			other := base
			switch changed {
			case "interface":
				other.InterfaceName = "eth1"
			case "index":
				other.InterfaceIndex = 1
			case "session":
				other.ProducerSessionID = "next"
			case "epoch":
				other.CaptureEpoch = "next"
			case "domain":
				other.ObservationDomain = 1
			case "vlan":
				layer, err := observationscope.NewVLANLayer(0x8100, 7)
				require.NoError(t, err)
				other.Layers = []observationscope.Layer{layer}
			case "tunnel":
				layer, err := observationscope.NewVXLANLayer(netip.MustParseAddrPort("192.0.2.10:40000"), netip.MustParseAddrPort("192.0.2.20:4789"), 7)
				require.NoError(t, err)
				other.Layers = []observationscope.Layer{layer}
			}
			var err error
			first.ObservationScope, err = observationscope.New(base)
			require.NoError(t, err)
			second.ObservationScope, err = observationscope.New(other)
			require.NoError(t, err)
			first.SourcePath, second.SourcePath = "", ""
			first.Provenance, second.Provenance = nil, nil
			original := second.ObservationScope
			owner := sipretention.New(0, 0)
			cfg := DefaultConfig()
			cfg.SIPRetention, cfg.MaxStreams = owner, 2
			handler := &hunterNamespaceMessages{}
			factory := NewReplaySipStreamFactoryWithConfig(t.Context(), handler, *cfg, nil)
			engine := pipeline.NewReassemblyEngine(factory, pipeline.DefaultReassemblyConfig())
			t.Cleanup(func() { require.NoError(t, engine.Close()) })
			processor := &VoIPPacketProcessor{assembler: engine}
			require.False(t, processor.ProcessPacket(first))
			require.False(t, processor.ProcessPacket(second))
			require.NoError(t, engine.Close())
			if changed == "same" {
				require.Equal(t, []string{string(message)}, handler.messages)
			} else {
				require.Empty(t, handler.messages)
			}
			require.Equal(t, original, second.ObservationScope)
			require.Zero(t, owner.Snapshot().PayloadBytes)
			require.Zero(t, owner.Snapshot().MetadataBytes)
		})
	}
}
