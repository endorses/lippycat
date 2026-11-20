package processorcount

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestTCPDiagnosticsLegacyReaderPreservesCaptureRunOwner(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	for _, message := range description.MessageType {
		if message.GetName() != "HunterStats" {
			continue
		}
		fields := []*descriptorpb.FieldDescriptorProto{}
		for _, field := range message.Field {
			if field.GetNumber() != 54 {
				fields = append(fields, field)
			}
		}
		message.Field = fields
	}
	legacy, err := protodesc.NewFile(description, protoregistry.GlobalFiles)
	require.NoError(t, err)
	for _, state := range []string{"absent", "empty", "zero", "exact max", "overflow", "future", "empty epoch"} {
		t.Run(state, func(t *testing.T) {
			metadata := &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "tcp-run", CountersSaturated: state == "overflow"}
			switch state {
			case "absent":
				metadata = nil
			case "empty":
				metadata = &management.DiagnosticCounterMetadata{}
			case "future":
				metadata.Version = 2
			case "empty epoch":
				metadata.CounterEpoch = ""
			}
			stats := &management.HunterStats{CounterEpoch: "capture", CountersSaturated: proto.Bool(false), TcpCounters: metadata}
			if state == "exact max" || state == "overflow" {
				stats.TcpEstablishedIdleRetentions = math.MaxUint64
				stats.TcpPreRearmDiscardedChunks = math.MaxUint64
				stats.TcpRearmRejectedChunks = math.MaxUint64
				stats.TcpRearmKeepaliveChunks = math.MaxUint64
				stats.TcpOrphanControls = math.MaxUint64
				stats.TcpAcceptRejectedControls = math.MaxUint64
				stats.TcpReplacementDroppedBytes = math.MaxUint64
			}
			hunter := &management.ConnectedHunter{HunterId: "tap-local", Stats: stats}
			for _, message := range []proto.Message{
				&management.HunterHeartbeat{Stats: stats},
				&management.StatusResponse{Hunters: []*management.ConnectedHunter{hunter}},
				&management.TopologyResponse{Processor: &management.ProcessorNode{Hunters: []*management.ConnectedHunter{hunter}, DownstreamProcessors: []*management.ProcessorNode{{Hunters: []*management.ConnectedHunter{hunter}}}}},
			} {
				wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
				require.NoError(t, err)
				older := dynamicpb.NewMessage(legacy.Messages().ByName(message.ProtoReflect().Descriptor().Name()))
				require.NoError(t, proto.Unmarshal(wire, older))
				retained, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
				require.NoError(t, err)
				require.Equal(t, wire, retained)
				restored := message.ProtoReflect().New().Interface()
				require.NoError(t, proto.Unmarshal(retained, restored))
				require.True(t, proto.Equal(message, restored))
			}
			require.Equal(t, state == "zero" || state == "exact max" || state == "overflow", ValidMetadata(metadata))
			require.False(t, stats.GetCountersSaturated())
		})
	}
}
