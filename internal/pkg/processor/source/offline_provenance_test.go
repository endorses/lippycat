package source

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func sourceOfflineWireFixture(t *testing.T, at time.Time) *data.PacketBatch {
	t.Helper()
	raw := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 127, 0, 0, 1, 127, 0, 0, 2}
	timestamp := &data.OfflineCaptureTime{Seconds: at.Unix(), Nanoseconds: uint32(at.Nanosecond())}
	ci := &data.OfflineCaptureInfo{Timestamp: timestamp, CaptureLength: 20, OriginalLength: 20, InterfaceIndex: 2}
	return &data.PacketBatch{HunterId: "edge", ProducerSessionId: "transport-session", CaptureEpoch: "transport-epoch", Sequence: 7, TimestampNs: 100, Packets: []*data.CapturedPacket{{Data: raw, LinkType: 101, CaptureLength: 20, OriginalLength: 20, InterfaceIndex: 2, InterfaceName: "input", TimestampNs: packetwire.OfflineLegacyTimestamp(at), OfflineProvenance: &data.OfflinePacketProvenance{
		Version: 1, InputFile: "duplicate.pcapng", ArgumentIndex: 3, PhysicalOrdinal: 9, LogicalSequence: 8, CaptureEpoch: "physical-file-epoch", Representation: 1, OriginalLinkType: 101, EffectiveLinkType: 101,
		Context: &data.OfflineCaptureContext{Format: 2, ByteOrder: 1, SectionId: 5, InterfaceId: 2, LinkType: 101, Snaplen: 65535, TimestampResolutionBase: 10, TimestampResolutionExponent: 9}, OriginalCapture: ci, EffectiveCapture: proto.Clone(ci).(*data.OfflineCaptureInfo), ObservationTime: proto.Clone(timestamp).(*data.OfflineCaptureTime)}}}}
}

func TestFromProtoBatchExplicitOfflinePreservesRemoteFactsWithoutAuthority(t *testing.T) {
	for name, at := range map[string]time.Time{"wide": time.Date(2500, 1, 1, 0, 0, 0, 3, time.UTC), "year-zero": time.Date(0, 1, 1, 0, 0, 0, 4, time.UTC), "go-zero": {}, "epoch": time.Unix(0, 0)} {
		t.Run(name, func(t *testing.T) {
			wire := sourceOfflineWireFixture(t, at)
			original := proto.Clone(wire)
			_, err := FromProtoBatchE(wire)
			require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
			batch, err := FromProtoBatchWithOfflineProvenanceE(wire)
			require.NoError(t, err)
			require.True(t, batch.HistoricalReplay)
			require.False(t, batch.MediaSourceTrusted)
			require.False(t, batch.RADIUSSourceTrusted)
			require.Zero(t, batch.ReplayPass)
			require.Equal(t, "transport-epoch", batch.CaptureEpoch)
			require.Equal(t, "transport-session", batch.ProducerSessionID)
			require.Len(t, batch.Envelopes, 1)
			e := batch.Envelopes[0]
			require.Equal(t, pipeline.SourceGRPC, e.Source.Kind)
			require.Equal(t, "transport-epoch", e.Source.CaptureEpoch)
			require.Equal(t, "physical-file-epoch", e.Source.ObservationScope.CaptureEpoch())
			require.True(t, at.Equal(e.CaptureTime))
			require.True(t, e.Source.ObservationTimeKnown)
			require.True(t, at.Equal(e.Source.ObservationTime))
			require.Equal(t, "duplicate.pcapng", e.Source.PacketProvenance.SourcePath)
			require.EqualValues(t, 3, e.Source.PacketProvenance.SourceIndex)
			require.EqualValues(t, 9, e.Source.PacketProvenance.PhysicalOrdinal)
			require.EqualValues(t, 5, e.Source.PacketProvenance.Context.SectionID)
			require.EqualValues(t, 2, e.Source.PacketProvenance.Context.InterfaceID)
			require.True(t, proto.Equal(original, wire), "internal conversion leaves wire facts immutable")
		})
	}
}

func TestFromProtoBatchExplicitOfflineMissingAndUnknownHighwater(t *testing.T) {
	wire := sourceOfflineWireFixture(t, time.Time{})
	p := wire.Packets[0].OfflineProvenance
	p.Context.TimestampMissing = true
	p.OriginalCapture.Timestamp = nil
	p.EffectiveCapture.Timestamp = &data.OfflineCaptureTime{Seconds: 10}
	p.ObservationTime = nil
	batch, err := FromProtoBatchWithOfflineProvenanceE(wire)
	require.NoError(t, err)
	e := batch.Envelopes[0]
	require.True(t, e.Source.PacketProvenance.Context.TimestampMissing)
	require.True(t, e.Source.PacketProvenance.OriginalCapture.Timestamp.IsZero())
	require.True(t, e.CaptureTime.Equal(time.Unix(10, 0)))
	require.False(t, e.Source.ObservationTimeKnown)
	require.True(t, e.Source.ObservationTime.IsZero())
	require.True(t, batch.HistoricalReplay)
	p.Version = 2
	batch, err = FromProtoBatchWithOfflineProvenanceE(wire)
	require.Error(t, err)
	require.Nil(t, batch)
	batch, err = FromProtoBatchWithOfflineProvenanceE(nil)
	require.NoError(t, err)
	require.Nil(t, batch)
	legacy := &data.PacketBatch{HunterId: "legacy", Packets: []*data.CapturedPacket{{Data: []byte{1}, LinkType: 1}}}
	batch, err = FromProtoBatchWithOfflineProvenanceE(legacy)
	require.NoError(t, err)
	require.False(t, batch.HistoricalReplay)
	require.Equal(t, pipeline.SourceGRPC, batch.Envelopes[0].Source.Kind)
	require.Nil(t, batch.Envelopes[0].Source.PacketProvenance)
}

func TestFromProtoBatchExplicitOfflineRejectsBatchShadow(t *testing.T) {
	wire := sourceOfflineWireFixture(t, time.Unix(1, 0))
	wire.ProtoReflect().SetUnknown([]byte{0x22, 0})
	batch, err := FromProtoBatchWithOfflineProvenanceE(wire)
	require.Error(t, err)
	require.Nil(t, batch)
}
