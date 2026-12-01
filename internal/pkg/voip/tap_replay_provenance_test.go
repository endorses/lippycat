//go:build tap || all

package voip

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestTapNativeSIPRetainsCompletingRecordDerivedProvenance(t *testing.T) {
	message := []byte("INVITE sip:b@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: file-origin\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
	injection := make(chan source.InjectedPacket, 2)
	handler := NewTapTCPHandler(injection)
	handler.SetApplicationFilter(&targetSubstringFilter{target: "file-origin"})
	owner := sipretention.New(0, 0)
	require.NoError(t, handler.SetSIPRetention(owner))
	config := voipprocessor.DefaultConfig()
	config.SIPRetention = owner
	registry := voipprocessor.New(config)
	t.Cleanup(registry.Close)
	handler.SetCallRegistry(registry)
	t.Cleanup(handler.Close)
	factory := NewReplaySipStreamFactoryWithConfig(context.Background(), handler, *GetConfig(), nil)
	engine := pipeline.NewReassemblyEngine(factory, pipeline.DefaultReassemblyConfig())
	t.Cleanup(func() { require.NoError(t, engine.Close()) })
	cut := len(message) / 2
	first := provenanceTestTCPPacket(t, 1, message[:cut])
	completing := provenanceTestTCPPacket(t, uint32(1+cut), message[cut:])
	completing.SourceSequence = 12
	completing.Packet.Metadata().Timestamp = time.Unix(101, 456)
	completing.ObservationTime, completing.ObservationTimeKnown = time.Unix(103, 0), true
	completing.Provenance.PhysicalOrdinal = 18
	completing.Provenance.LogicalSequence = 12
	completing.Provenance.OriginalCapture = completing.Packet.Metadata().CaptureInfo
	origin := *completing.Provenance
	for _, info := range []capture.PacketInfo{first, completing} {
		env := envelopeForObservedVoIPPacket(info)
		ci := info.Packet.Metadata().CaptureInfo
		ci.AncillaryData = append(append([]any(nil), ci.AncillaryData...), env.Source)
		require.NoError(t, engine.AssembleWithContext(env, tapReplayAssemblyContext{ci}))
	}
	require.NoError(t, engine.Close())
	handler.Close()
	select {
	case output := <-injection:
		if output.ReleaseSIPResult != nil {
			defer output.ReleaseSIPResult()
		}
		info := output.PacketInfo
		require.Equal(t, "file-origin", output.Metadata.GetSip().GetCallId())
		require.Equal(t, completing.SourcePath, info.SourcePath)
		require.Equal(t, completing.SourceIndex, info.SourceIndex)
		require.Equal(t, completing.SourceSequence, info.SourceSequence)
		require.Equal(t, completing.SourceInterfaceID, info.SourceInterfaceID)
		require.Equal(t, completing.ObservationScope, info.ObservationScope)
		require.True(t, info.ObservationTimeKnown)
		require.Equal(t, completing.ObservationTime, info.ObservationTime)
		require.Equal(t, completing.Packet.Metadata().Timestamp, info.Packet.Metadata().Timestamp)
		require.EqualValues(t, 13, capture.CapturePolicyGeneration(info.Packet))
		require.NotNil(t, info.Provenance)
		require.NotSame(t, completing.Provenance, info.Provenance)
		require.True(t, info.Provenance.Derived)
		require.Equal(t, offline.Locator{}, info.Provenance.Locator, "synthetic bytes must never claim the original segment locator")
		require.Equal(t, origin.Context, info.Provenance.Context)
		require.Equal(t, origin.PhysicalOrdinal, info.Provenance.PhysicalOrdinal)
		require.Equal(t, origin.OriginalCapture, info.Provenance.OriginalCapture)
		require.Equal(t, origin.OriginalLinkType, info.Provenance.OriginalLinkType)
		require.Equal(t, info.Packet.Metadata().CaptureInfo, info.Provenance.EffectiveCapture)
		require.Equal(t, info.LinkType, info.Provenance.EffectiveLinkType)
		require.Equal(t, origin, *completing.Provenance, "conversion cannot mutate physical source provenance")
	case <-time.After(5 * time.Second):
		t.Fatal("native EOF did not deliver synthesized SIP provenance")
	}
}

type tapReplayAssemblyContext struct{ info gopacket.CaptureInfo }

func (c tapReplayAssemblyContext) GetCaptureInfo() gopacket.CaptureInfo { return c.info }
