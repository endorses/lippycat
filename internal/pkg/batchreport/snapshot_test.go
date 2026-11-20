package batchreport

import (
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestNewProjectsOnlyKnownStatisticsAndBatchHeader(t *testing.T) {
	stats := &data.BatchStats{}
	fields := stats.ProtoReflect().Descriptor().Fields()
	for index := range fields.Len() {
		field := fields.Get(index)
		var value protoreflect.Value
		switch field.Kind() {
		case protoreflect.Uint64Kind:
			value = protoreflect.ValueOfUint64(uint64(field.Number()))
		case protoreflect.Uint32Kind:
			value = protoreflect.ValueOfUint32(uint32(field.Number()))
		case protoreflect.BoolKind:
			value = protoreflect.ValueOfBool(false)
		case protoreflect.StringKind:
			value = protoreflect.ValueOfString("source-counter-epoch")
		default:
			t.Fatalf("new statistics field %s needs an explicit projection contract", field.Name())
		}
		stats.ProtoReflect().Set(field, value)
	}
	expected := proto.Clone(stats)
	secret := strings.Repeat("opaque-content-", 100)
	unknown := protowire.AppendTag(nil, 5000, protowire.BytesType)
	unknown = protowire.AppendString(unknown, secret)
	stats.ProtoReflect().SetUnknown(unknown)
	batch := &data.PacketBatch{HunterId: "origin", ProducerSessionId: "producer-session", CaptureEpoch: "capture-epoch", Sequence: 17, TimestampNs: -123,
		Stats: stats, SignedCapturePolicy: []byte(secret), Packets: []*data.CapturedPacket{{Data: []byte(secret)}},
	}
	duplicate := false
	arrival := time.Unix(2000, 99)
	report := New(batch, management.PacketBatchIngress_PACKET_BATCH_INGRESS_RELAY, "immediate-relay", arrival, management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN, &duplicate)
	require.Empty(t, report.OwnerEpoch, "only the current local owner installs its observation lifetime")
	require.Equal(t, "origin", report.SourceId)
	require.Equal(t, "immediate-relay", report.PeerId)
	require.Equal(t, "producer-session", report.ProducerSessionId)
	require.Equal(t, "capture-epoch", report.CaptureEpoch)
	require.EqualValues(t, 17, report.BatchSequence)
	require.EqualValues(t, -123, report.BatchCreatedNs)
	require.Equal(t, arrival.UnixNano(), report.ReceivedAtNs)
	require.True(t, proto.Equal(expected, report.Stats), "all known scalars and optional presence must survive")
	require.Empty(t, report.Stats.ProtoReflect().GetUnknown())
	wire, err := proto.Marshal(report)
	require.NoError(t, err)
	require.NotContains(t, string(wire), secret, "diagnostics never retain packets, proofs or opaque unknown payload")
	*stats.CountersSaturated = true
	*stats.QueueGaugesAvailable = true
	*stats.BatchQueueRefusedPacketProducts = 999
	duplicate = true
	require.False(t, *report.Stats.CountersSaturated)
	require.False(t, *report.Stats.QueueGaugesAvailable)
	require.EqualValues(t, 16, *report.Stats.BatchQueueRefusedPacketProducts)
	require.False(t, *report.Duplicate)
}

func TestStatisticsAndReportProjectionPreservesAbsenceAndExplicitZero(t *testing.T) {
	require.Nil(t, CloneStats(nil))
	require.Nil(t, CloneReport(nil))
	require.Nil(t, New(nil, 0, "", time.Time{}, 0, nil))
	for _, stats := range []*data.BatchStats{nil, {}, {
		RetirementDiscards: proto.Uint64(0), CountersSaturated: proto.Bool(false),
		BatchQueueRefusedPacketProducts: proto.Uint64(0), CaptureQueueRetiredPacketProducts: proto.Uint64(0),
		QueueGaugesAvailable: proto.Bool(true), BufferUsageAvailable: proto.Bool(false),
	}} {
		report := New(&data.PacketBatch{HunterId: "edge", Stats: stats}, management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, "edge", time.Unix(0, 0), management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN, nil)
		report.OwnerEpoch = "registration-observation"
		require.True(t, ValidReport(report), "legacy epochs/times and absent statistics are separately unavailable")
		copy := CloneReport(report)
		require.True(t, proto.Equal(report, copy))
		require.Nil(t, copy.Duplicate)
		if stats != nil {
			require.NotSame(t, stats, copy.Stats)
			if stats.RetirementDiscards != nil {
				*copy.Stats.RetirementDiscards = 42
				require.Zero(t, *stats.RetirementDiscards)
			}
		}
	}
}

func TestManagementClonePreservesFutureFieldsButQualificationDoesNotGuess(t *testing.T) {
	set := &management.PacketBatchReportSet{Version: Version, ReceiverId: "processor"}
	require.True(t, ValidSet(set), "supported empty is different from absent")
	require.False(t, ValidSet(nil))
	set.ProtoReflect().SetUnknown([]byte{0x80, 0x06, 1})
	copy := CloneSet(set)
	require.True(t, proto.Equal(set, copy))
	copy.ReceiverId = "other"
	require.Equal(t, "processor", set.ReceiverId)
	set.Version++
	require.False(t, ValidSet(set))
	set.Version, set.ReceiverId = Version, ""
	require.False(t, ValidSet(set))
	require.Nil(t, CloneSet(nil))
	require.False(t, ValidReport(nil))
	valid := &management.PacketBatchReport{OwnerEpoch: "owner", Ingress: management.PacketBatchIngress_PACKET_BATCH_INGRESS_LOCAL, PeerId: "tap", SourceId: "local"}
	require.True(t, ValidReport(valid))
	for _, mutate := range []func(*management.PacketBatchReport){
		func(r *management.PacketBatchReport) { r.OwnerEpoch = "" },
		func(r *management.PacketBatchReport) { r.PeerId = "" },
		func(r *management.PacketBatchReport) { r.SourceId = "" },
		func(r *management.PacketBatchReport) { r.Ingress = 0 },
		func(r *management.PacketBatchReport) { r.Ingress = 99 },
		func(r *management.PacketBatchReport) { r.Replay = 99 },
	} {
		candidate := CloneReport(valid)
		mutate(candidate)
		require.False(t, ValidReport(candidate))
	}
}
