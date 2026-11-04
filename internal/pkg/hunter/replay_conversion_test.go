//go:build hunter || all

package hunter

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func replayConversionFixture(t *testing.T, at time.Time) capture.PacketInfo {
	t.Helper()
	packet := gopacket.NewPacket([]byte{0x45, 0x00}, layers.LinkTypeRaw, gopacket.Default)
	packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: at, CaptureLength: 2, Length: 20, InterfaceIndex: 99}
	scope, err := observationscope.New(observationscope.Facts{
		CaptureEpoch: "file-pass", InputFile: "trace.pcapng", FileArgumentIndex: 3, FileArgumentIndexKnown: true,
		FileInterfaceID: 7, FileInterfaceIDKnown: true, ObservationDomain: 5, ObservationDomainKnown: true,
	})
	require.NoError(t, err)
	capture.StampObservationScope(packet, scope)
	return capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeRaw, Interface: "trace.pcapng", ObservationScope: scope,
		SourcePath: "trace.pcapng", SourceIndex: 0, SourceInterfaceID: 0, SourceSequence: 17,
		Provenance: &offline.PacketProvenance{SourcePath: "trace.pcapng", PhysicalOrdinal: 23, LogicalSequence: 17, OriginalCapture: packet.Metadata().CaptureInfo}}
}

func TestHunterReplayConversionPreservesExactRecordFacts(t *testing.T) {
	for _, at := range []time.Time{time.Time{}, time.Unix(0, 0).UTC(), time.Unix(1<<40, 123).UTC()} {
		info := replayConversionFixture(t, at)
		envelope := (&Hunter{config: Config{HunterID: "hunter-file"}}).convertPacket(info)
		require.Equal(t, pipeline.SourcePCAPReplay, envelope.Source.Kind)
		require.Equal(t, at, envelope.CaptureTime)
		require.Equal(t, info.Packet.Data(), envelope.Data)
		require.Equal(t, 2, envelope.CaptureLength)
		require.Equal(t, 20, envelope.OriginalLength)
		require.Equal(t, "hunter-file", envelope.Source.NodeID)
		require.Equal(t, info.SourcePath, envelope.Source.InputFile)
		require.Zero(t, envelope.Source.ArgumentIndex, "explicit known zero must not be replaced by a stamp")
		require.Zero(t, envelope.Source.InterfaceIndex)
		require.Equal(t, info.SourceSequence, envelope.Source.LogicalSequence)
		require.Same(t, info.Provenance, envelope.Source.PacketProvenance)
		require.Equal(t, info.ObservationScope, envelope.Source.ObservationScope)
	}
}

func TestHunterReplayConversionRecognizesEachFiniteMarker(t *testing.T) {
	for _, marker := range []string{"path", "provenance", "scope"} {
		t.Run(marker, func(t *testing.T) {
			info := replayConversionFixture(t, time.Time{})
			info.SourcePath, info.Provenance, info.ObservationScope = "", nil, observationscope.Scope{}
			scope := capture.PacketObservationScope(info.Packet)
			capture.StampObservationScope(info.Packet, observationscope.Scope{})
			switch marker {
			case "path":
				info.SourcePath = "trace.pcapng"
			case "provenance":
				info.Provenance = &offline.PacketProvenance{}
			case "scope":
				capture.StampObservationScope(info.Packet, scope)
			}
			envelope := (&Hunter{}).convertPacket(info)
			require.Equal(t, pipeline.SourcePCAPReplay, envelope.Source.Kind)
			require.True(t, envelope.CaptureTime.IsZero())
		})
	}
}

func TestHunterReplayProofForwardingPreservesRecordAndSelection(t *testing.T) {
	var batches []*pipeline.PacketBatch
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	producer := forwarding.New(forwarding.Config{BatchSize: 2, ValidateCaptureSelection: func(envelope *pipeline.PacketEnvelope) bool {
		return bytes.Equal(envelope.CaptureSelectionProof, []byte("frozen-proof"))
	}, BatchSink: func(batch *pipeline.PacketBatch) error {
		batches = append(batches, batch)
		return nil
	}}, stats.New(), nil, ctx, nil)
	t.Cleanup(func() { require.NoError(t, producer.Close()) })
	h := &Hunter{packetProducer: producer}
	info := replayConversionFixture(t, time.Unix(1<<40, 123).UTC())
	current := true
	proof := []byte("frozen-proof")
	require.NoError(t, h.ForwardPacketInfoWithCaptureSelectionProof(info, nil, []string{"direct"}, []string{"inherited"}, proof, func() bool { return current }))
	proof[0] = 'X' // The selected envelope owns its immutable evidence bytes.
	producer.SendBatch()
	require.Len(t, batches, 1)
	envelope := batches[0].Packets[0]
	require.Equal(t, pipeline.SourcePCAPReplay, envelope.Source.Kind)
	require.Equal(t, info.Packet.Metadata().Timestamp, envelope.CaptureTime)
	require.Same(t, info.Provenance, envelope.Source.PacketProvenance)
	require.EqualValues(t, 5, envelope.Source.ObservationDomain)
	require.True(t, envelope.Source.ObservationDomainKnown)
	require.Equal(t, []string{"direct", "inherited"}, envelope.MatchedFilterIDs)
	require.Equal(t, []byte("frozen-proof"), envelope.CaptureSelectionProof)
	require.NoError(t, h.ForwardPacketInfoWithCaptureSelectionProof(info, nil, nil, nil, nil, func() bool { return current }))
	current = false
	producer.SendBatch()
	require.Len(t, batches, 1, "revocation before sealing must withhold the pending original")
	require.ErrorIs(t, h.ForwardPacketInfoWithCaptureSelectionProof(info, nil, nil, nil, nil, func() bool { return current }), forwarding.ErrCaptureProvenance)

	// A legacy packet-only callback preserves available stamped facts without
	// manufacturing the physical locator/ordinal that its API cannot carry.
	require.NoError(t, h.ForwardPacketWithCaptureSelectionProof(info.Packet, nil, info.Interface, info.LinkType, nil, nil, nil, nil))
	producer.SendBatch()
	require.Len(t, batches, 2)
	legacy := batches[1].Packets[0]
	require.Equal(t, pipeline.SourcePCAPReplay, legacy.Source.Kind)
	require.Equal(t, info.Packet.Metadata().Timestamp, legacy.CaptureTime)
	require.EqualValues(t, 3, legacy.Source.ArgumentIndex)
	require.EqualValues(t, 7, legacy.Source.InterfaceIndex)
	require.Equal(t, info.SourcePath, legacy.Source.InputFile)
	require.Nil(t, legacy.Source.PacketProvenance)
}
