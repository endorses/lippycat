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

func TestProcessingProjectionMixedPreservesExactFileAndLegacyFacts(t *testing.T) {
	for _, at := range []time.Time{time.Time{}, time.Unix(0, 0), time.Date(2500, 1, 1, 0, 0, 0, 13, time.UTC)} {
		t.Run(at.String(), func(t *testing.T) {
			wire := sourceOfflineWireFixture(t, at)
			wire.SignedCapturePolicy = []byte("signed-policy")
			wire.Stats = &data.BatchStats{CounterEpoch: "counter", TotalCaptured: 13, FilteredMatched: 9, Dropped: 2, BufferUsage: 25, CountersSaturated: proto.Bool(false), CaptureQueueRetiredPacketProducts: proto.Uint64(0), BatchQueueRefusedPacketProducts: proto.Uint64(3), RetirementDiscards: proto.Uint64(0)}
			legacy := proto.Clone(wire.Packets[0]).(*data.CapturedPacket)
			legacy.OfflineProvenance = nil
			legacy.TimestampNs = 123
			wire.Packets = append(wire.Packets, legacy)
			before := proto.Clone(wire)
			batch, err := FromProtoBatchWithOfflineProvenanceE(wire)
			require.NoError(t, err)
			require.EqualValues(t, 1, batch.OfflineProvenanceVersion)
			batch.DetectionOwner = "local-ingress"
			batch.MediaSourceTrusted = true
			batch.RADIUSSourceTrusted = true
			batch.ReplayPass = 7
			require.Equal(t, pipeline.SourceGRPC, batch.Envelopes[0].Source.Kind)
			output, err := batch.ToProcessingProtoBatchE()
			require.NoError(t, err)
			require.Equal(t, wire.HunterId, output.HunterId)
			require.Equal(t, wire.ProducerSessionId, output.ProducerSessionId)
			require.Equal(t, wire.CaptureEpoch, output.CaptureEpoch)
			require.Equal(t, wire.Sequence, output.Sequence)
			require.Equal(t, wire.TimestampNs, output.TimestampNs)
			require.Equal(t, wire.SignedCapturePolicy, output.SignedCapturePolicy)
			require.True(t, proto.Equal(wire.Stats, output.Stats))
			require.True(t, proto.Equal(wire.Packets[0].OfflineProvenance, output.Packets[0].OfflineProvenance))
			require.Equal(t, wire.Packets[0].Data, output.Packets[0].Data)
			require.Nil(t, output.Packets[1].OfflineProvenance)
			require.Equal(t, int64(123), output.Packets[1].TimestampNs)
			require.True(t, proto.Equal(before, wire))
			require.Equal(t, "local-ingress", batch.DetectionOwner)
			require.True(t, batch.MediaSourceTrusted)
			require.True(t, batch.RADIUSSourceTrusted)
			require.EqualValues(t, 7, batch.ReplayPass)
			require.Equal(t, pipeline.SourceGRPC, batch.Envelopes[0].Source.Kind)
			require.Equal(t, "physical-file-epoch", batch.Envelopes[0].Source.ObservationScope.CaptureEpoch())
			_, err = batch.ToProtoBatchE()
			require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
			output.Packets[0].Data[0] ^= 0xff
			output.SignedCapturePolicy[0] ^= 0xff
			require.True(t, proto.Equal(before, wire), "projection owns its output")
		})
	}
}

func TestProcessingProjectionMissingTimeUnknownEpochAndMalformedRefusal(t *testing.T) {
	wire := sourceOfflineWireFixture(t, time.Time{})
	value := wire.Packets[0].OfflineProvenance
	value.CaptureEpoch = ""
	value.Context.TimestampMissing = true
	value.OriginalCapture.Timestamp = nil
	value.EffectiveCapture.Timestamp = &data.OfflineCaptureTime{Seconds: 100}
	value.ObservationTime = nil
	batch, err := FromProtoBatchWithOfflineProvenanceE(wire)
	require.NoError(t, err)
	output, err := batch.ToProcessingProtoBatchE()
	require.NoError(t, err)
	require.True(t, proto.Equal(value, output.Packets[0].OfflineProvenance))
	require.Empty(t, output.Packets[0].OfflineProvenance.CaptureEpoch)
	require.False(t, batch.Envelopes[0].Source.ObservationTimeKnown)
	batch.Envelopes[0].Source.PacketProvenance.EffectiveCapture.Length++
	output, err = batch.ToProcessingProtoBatchE()
	require.Error(t, err)
	require.Nil(t, output, "malformed supplied provenance must never fall back")
}

func TestProcessingProjectionVersionSelectionIsExplicit(t *testing.T) {
	wire := sourceOfflineWireFixture(t, time.Unix(1, 0))
	wire.Packets[0].OfflineProvenance = nil
	legacy, err := FromProtoBatchE(wire)
	require.NoError(t, err)
	require.Zero(t, legacy.OfflineProvenanceVersion)
	want, err := legacy.ToProtoBatchE()
	require.NoError(t, err)
	got, err := legacy.ToProcessingProtoBatchE()
	require.NoError(t, err)
	require.True(t, proto.Equal(want, got))
	selected, err := FromProtoBatchWithOfflineProvenanceE(wire)
	require.NoError(t, err)
	require.EqualValues(t, 1, selected.OfflineProvenanceVersion, "explicit selection survives even all-legacy input")
	_, err = selected.ToProtoBatchE()
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
	_, err = selected.ToProcessingProtoBatchE()
	require.NoError(t, err)
	selected.OfflineProvenanceVersion = 2
	_, err = selected.ToProcessingProtoBatchE()
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
	_, err = selected.ToProtoBatchE()
	require.ErrorIs(t, err, packetwire.ErrOfflineProvenanceUnsupported)
	var absent *PacketBatch
	got, err = absent.ToProcessingProtoBatchE()
	require.NoError(t, err)
	require.Nil(t, got)
}
