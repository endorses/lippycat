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
		case protoreflect.MessageKind:
			require.Equal(t, protoreflect.Name("packet_queues"), field.Name(), "new statistics messages need an explicit projection contract")
			require.Equal(t, protoreflect.FullName("lippycat.data.PacketQueueTelemetry"), field.Message().FullName())
			queues := &data.PacketQueueTelemetry{}
			populateQueueProjectionContract(t, queues.ProtoReflect())
			value = protoreflect.ValueOfMessage(queues.ProtoReflect())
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
	walkQueueProjectionMessages(stats.PacketQueues.ProtoReflect(), func(message protoreflect.Message) { message.SetUnknown(unknown) })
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
	require.True(t, proto.Equal(expected, report.Stats), "all known scalars, optional presence and nested queue fields must survive")
	require.Empty(t, report.Stats.ProtoReflect().GetUnknown())
	walkQueueProjectionMessages(report.Stats.PacketQueues.ProtoReflect(), func(message protoreflect.Message) {
		require.Empty(t, message.GetUnknown(), "nested queue diagnostics cannot retain opaque payload")
	})
	wire, err := proto.Marshal(report)
	require.NoError(t, err)
	require.NotContains(t, string(wire), secret, "diagnostics never retain packets, proofs or opaque unknown payload")
	*stats.CountersSaturated = true
	*stats.QueueGaugesAvailable = true
	*stats.BatchQueueRefusedPacketProducts = 999
	*stats.ShutdownDiscardedPacketProducts = 87
	*stats.ManagerRetirementDiscardedPacketProducts = 88
	*stats.ForwardingRepresentationRefusedPacketProducts = 88
	*stats.BestEffortNoStreamPacketProducts = 97
	*stats.BestEffortEncodingErrorPacketProducts = 98
	*stats.NativeAnalysisLostOriginalRecords = 99
	require.Equal(t, expected.(*data.BatchStats).ShutdownDiscardedPacketProducts, report.Stats.ShutdownDiscardedPacketProducts)
	require.Equal(t, expected.(*data.BatchStats).ManagerRetirementDiscardedPacketProducts, report.Stats.ManagerRetirementDiscardedPacketProducts)
	require.Equal(t, expected.(*data.BatchStats).ForwardingRepresentationRefusedPacketProducts, report.Stats.ForwardingRepresentationRefusedPacketProducts)
	require.Equal(t, expected.(*data.BatchStats).BestEffortNoStreamPacketProducts, report.Stats.BestEffortNoStreamPacketProducts)
	require.Equal(t, expected.(*data.BatchStats).BestEffortEncodingErrorPacketProducts, report.Stats.BestEffortEncodingErrorPacketProducts)
	require.Equal(t, expected.(*data.BatchStats).NativeAnalysisLostOriginalRecords, report.Stats.NativeAnalysisLostOriginalRecords)
	duplicate = true
	require.False(t, *report.Stats.CountersSaturated)
	require.False(t, *report.Stats.QueueGaugesAvailable)
	require.EqualValues(t, 16, *report.Stats.BatchQueueRefusedPacketProducts)
	require.False(t, *report.Duplicate)
	stats.PacketQueues.Capture.OwnerEpoch = "producer-reused"
	stats.PacketQueues.InputPayload.ReservedBytes = 999
	stats.PacketQueues.ForwardingPayload.CreditBytes = 999
	stats.PacketQueues.BatchQueue.Len = 999
	require.NotEqual(t, "producer-reused", report.Stats.PacketQueues.Capture.OwnerEpoch)
	require.EqualValues(t, 2, report.Stats.PacketQueues.InputPayload.ReservedBytes)
	require.EqualValues(t, 5, report.Stats.PacketQueues.ForwardingPayload.CreditBytes)
	require.EqualValues(t, 2, report.Stats.PacketQueues.BatchQueue.Len)
}

func TestStatisticsAndReportProjectionPreservesAbsenceAndExplicitZero(t *testing.T) {
	require.Nil(t, CloneStats(nil))
	require.Nil(t, CloneReport(nil))
	require.Nil(t, New(nil, 0, "", time.Time{}, 0, nil))
	for _, stats := range []*data.BatchStats{nil, {}, {
		RetirementDiscards: proto.Uint64(0), CountersSaturated: proto.Bool(false),
		BatchQueueRefusedPacketProducts: proto.Uint64(0), CaptureQueueRetiredPacketProducts: proto.Uint64(0),
		QueueGaugesAvailable: proto.Bool(true), BufferUsageAvailable: proto.Bool(false),
		NativeAnalysisLostOriginalRecords: proto.Uint64(0),
	}} {
		report := New(&data.PacketBatch{HunterId: "edge", Stats: stats}, management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, "edge", time.Unix(0, 0), management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN, nil)
		report.OwnerEpoch = "registration-observation"
		require.True(t, ValidReport(report), "legacy epochs/times and absent statistics are separately unavailable")
		copy := CloneReport(report)
		require.True(t, proto.Equal(report, copy))
		require.Nil(t, copy.Duplicate)
		if stats != nil {
			require.NotSame(t, stats, copy.Stats)
			require.Equal(t, stats.NativeAnalysisLostOriginalRecords, copy.Stats.NativeAnalysisLostOriginalRecords)
			if stats.RetirementDiscards != nil {
				*copy.Stats.RetirementDiscards = 42
				require.Zero(t, *stats.RetirementDiscards)
			}
			if stats.NativeAnalysisLostOriginalRecords != nil {
				*copy.Stats.NativeAnalysisLostOriginalRecords = 43
				require.Zero(t, *stats.NativeAnalysisLostOriginalRecords)
				require.Zero(t, *report.Stats.NativeAnalysisLostOriginalRecords)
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

// Populate every known nested scalar so adding a field without extending the
// diagnostic whitelist fails equality, while adding a new message/kind requires
// an explicit contract here rather than silently accepting arbitrary content.
func populateQueueProjectionContract(t *testing.T, message protoreflect.Message) {
	t.Helper()
	fields := message.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		field := fields.Get(i)
		if field.IsList() {
			require.Equal(t, protoreflect.Name("holdings"), field.Name())
			require.Equal(t, protoreflect.FullName("lippycat.data.PacketHoldingObservation"), field.Message().FullName())
			list := message.Mutable(field).List()
			item := list.NewElement()
			populateQueueProjectionContract(t, item.Message())
			list.Append(item)
			continue
		}
		require.False(t, field.IsMap())
		switch field.Kind() {
		case protoreflect.BoolKind:
			message.Set(field, protoreflect.ValueOfBool(true))
		case protoreflect.EnumKind:
			require.Equal(t, protoreflect.FullName("lippycat.data.PacketHoldingKind"), field.Enum().FullName())
			message.Set(field, protoreflect.ValueOfEnum(1))
		case protoreflect.Uint64Kind:
			message.Set(field, protoreflect.ValueOfUint64(uint64(field.Number())))
		case protoreflect.Uint32Kind:
			message.Set(field, protoreflect.ValueOfUint32(uint32(field.Number())))
		case protoreflect.StringKind:
			message.Set(field, protoreflect.ValueOfString("queue-owner-"+string(message.Descriptor().Name())))
		case protoreflect.MessageKind:
			switch field.Message().FullName() {
			case "lippycat.data.CapturePacketQueues", "lippycat.data.CaptureInputPayloadReservation", "lippycat.data.ForwardingPayloadReservation", "lippycat.data.PacketBatchQueue":
				populateQueueProjectionContract(t, message.Mutable(field).Message())
			default:
				t.Fatalf("new queue message %s needs an explicit projection contract", field.Message().FullName())
			}
		default:
			t.Fatalf("new queue field %s needs an explicit projection contract", field.FullName())
		}
	}
}
func walkQueueProjectionMessages(message protoreflect.Message, visit func(protoreflect.Message)) {
	visit(message)
	message.Range(func(field protoreflect.FieldDescriptor, value protoreflect.Value) bool {
		if field.Kind() == protoreflect.MessageKind {
			if field.IsList() {
				list := value.List()
				for i := 0; i < list.Len(); i++ {
					walkQueueProjectionMessages(list.Get(i).Message(), visit)
				}
			} else {
				walkQueueProjectionMessages(value.Message(), visit)
			}
		}
		return true
	})
}
