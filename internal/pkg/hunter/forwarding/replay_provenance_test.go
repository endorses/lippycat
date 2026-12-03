//go:build hunter || all

package forwarding

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/stretchr/testify/require"
)

func TestForwardingReplayConversionPreservesOriginalFacts(t *testing.T) {
	for _, at := range []time.Time{{}, time.Unix(0, 0).UTC(), time.Unix(1<<34, 123).UTC()} {
		t.Run(at.String(), func(t *testing.T) {
			info := sipPacketInfo(t)
			info.Packet.Metadata().Timestamp = at
			info.Packet.Metadata().InterfaceIndex = 99
			info.SourcePath = "/captures/original.pcapng"
			info.SourceIndex = 3
			info.SourceSequence = 71
			info.SourceInterfaceID = 8
			scope, err := observationscope.New(observationscope.Facts{NodeID: "hunter", CaptureEpoch: "finite-epoch", InputFile: info.SourcePath})
			require.NoError(t, err)
			info.ObservationScope = scope
			info.Provenance = &offline.PacketProvenance{SourcePath: info.SourcePath, SourceIndex: 3, PhysicalOrdinal: 72, LogicalSequence: 71, OriginalCapture: info.Packet.Metadata().CaptureInfo}
			capture.StampCapturePolicy(info.Packet, 17)
			got := convertPacket(info, []string{"selected"})
			require.Equal(t, at, got.CaptureTime)
			require.Equal(t, pipeline.SourcePCAPReplay, got.Source.Kind)
			require.Equal(t, scope, got.Source.ObservationScope)
			require.Equal(t, info.SourcePath, got.Source.InputFile)
			require.Equal(t, info.SourceIndex, got.Source.ArgumentIndex)
			require.Equal(t, info.SourceSequence, got.Source.LogicalSequence)
			require.Equal(t, info.SourceInterfaceID, got.Source.InterfaceIndex)
			require.Same(t, info.Provenance, got.Source.PacketProvenance)
			require.EqualValues(t, 17, got.Source.CapturePolicyGeneration)
			require.Equal(t, []string{"selected"}, got.MatchedFilterIDs)
			require.Equal(t, []string{"selected"}, got.DirectMatchedFilterIDs)
			require.Equal(t, info.Packet.Data(), got.Data)
		})
	}
}

func TestForwardingReplayDetectionUsesRetainedScopeOrProvenance(t *testing.T) {
	for _, marker := range []string{"scope", "packet scope", "provenance"} {
		t.Run(marker, func(t *testing.T) {
			info := sipPacketInfo(t)
			info.Packet.Metadata().Timestamp = time.Time{}
			switch marker {
			case "provenance":
				info.Provenance = &offline.PacketProvenance{}
			default:
				scope, err := observationscope.New(observationscope.Facts{CaptureEpoch: "epoch", InputFile: "input.pcap"})
				require.NoError(t, err)
				if marker == "scope" {
					info.ObservationScope = scope
				} else {
					capture.StampObservationScope(info.Packet, scope)
				}
			}
			got := convertPacket(info, nil)
			require.Equal(t, pipeline.SourcePCAPReplay, got.Source.Kind)
			require.True(t, got.CaptureTime.IsZero())
		})
	}
}

func TestForwardingReplayBatchSinkPreservesSelectionAndSource(t *testing.T) {
	info := sipPacketInfo(t)
	info.SourcePath = "input.pcap"
	info.SourceSequence = 42
	info.Packet.Metadata().Timestamp = time.Unix(0, 0).UTC()
	var accepted *pipeline.PacketBatch
	m := New(Config{HunterID: "hunter", BatchSize: 10, ValidateCaptureSelection: func(env *pipeline.PacketEnvelope) bool { return string(env.CaptureSelectionProof) == "immutable-proof" }, BatchSink: func(batch *pipeline.PacketBatch) error { accepted = batch; return nil }}, &flowStats{}, nil, context.Background(), nil)
	defer func() { require.NoError(t, m.Close()) }()
	env := convertPacket(info, []string{"proof-filter"})
	env.CaptureSelectionProof = []byte("immutable-proof")
	_, err := m.AddObservedPacket(env)
	require.NoError(t, err)
	m.SendBatch()
	require.NotNil(t, accepted)
	require.Equal(t, pipeline.SourcePCAPReplay, accepted.Source.Kind)
	require.Same(t, env, accepted.Packets[0])
	require.Equal(t, []byte("immutable-proof"), accepted.Packets[0].CaptureSelectionProof)
	require.EqualValues(t, 42, accepted.Packets[0].Source.LogicalSequence)
}

type replaySourceProvider struct {
	testPacketBufferProvider
	offline bool
}

func (p replaySourceProvider) IsOffline() bool { return p.offline }

func TestForwardingReplayLegacyDiskRoundTripDoesNotInventFacts(t *testing.T) {
	for _, provider := range []PacketBufferProvider{nil, replaySourceProvider{}} {
		ctx, cancel := context.WithCancel(t.Context())
		m := New(Config{BatchSize: 1, DiskBufferEnabled: true, DiskBufferDir: t.TempDir(), DiskBufferMaxSize: 1 << 20, DeferAdmission: true}, &flowStats{}, provider, ctx, nil)
		t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
		info := sipPacketInfo(t)
		info.SourcePath = "original.pcap"
		info.Packet.Metadata().Timestamp = time.Unix(0, 0).UTC()
		info.Provenance = &offline.PacketProvenance{SourcePath: info.SourcePath}
		original := convertPacket(info, nil)
		wire, err := grpcadapter.ToPacketBatch(&pipeline.PacketBatch{Sequence: 7, Packets: []*pipeline.PacketEnvelope{original}})
		require.NoError(t, err)
		require.NoError(t, m.diskBuffer.Write(wire))
		wire, err = m.diskBuffer.Read()
		require.NoError(t, err)
		restored, err := m.decodeDiskBatch(wire, nil, nil)
		require.NoError(t, err)
		require.Equal(t, pipeline.SourcePCAPReplay, restored.Source.Kind)
		require.Equal(t, pipeline.SourcePCAPReplay, restored.Packets[0].Source.Kind, "current live owner cannot establish recovered history")
		require.Empty(t, restored.Packets[0].Source.InputFile, "legacy storage cannot restore file facts")
		require.Nil(t, restored.Packets[0].Source.PacketProvenance)
	}
}

func TestForwardingReplayMixedBatchKindPreservesEachOriginal(t *testing.T) {
	live := &pipeline.PacketEnvelope{Source: pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture}}
	replay := &pipeline.PacketEnvelope{Source: pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay, InputFile: "input.pcap"}}
	require.Equal(t, pipeline.SourcePCAPReplay, batchSourceKind([]*pipeline.PacketEnvelope{live, replay}))
	require.Equal(t, pipeline.SourceLiveCapture, live.Source.Kind)
	require.Equal(t, "input.pcap", replay.Source.InputFile)
}
