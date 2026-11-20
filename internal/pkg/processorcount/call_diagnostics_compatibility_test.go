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

func TestCallDiagnosticsLegacyReaderPreservesIndependentOwners(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	removed := map[string]map[int32]bool{"SIPRetryTelemetry": {6: true}, "PcapWriterTelemetry": {11: true, 12: true}, "ProcessorStats": {30: true}, "ProcessorNode": {15: true, 16: true}}
	for _, message := range description.MessageType {
		fields := []*descriptorpb.FieldDescriptorProto{}
		for _, field := range message.Field {
			if !removed[message.GetName()][field.GetNumber()] {
				fields = append(fields, field)
			}
		}
		message.Field = fields
	}
	legacy, err := protodesc.NewFile(description, protoregistry.GlobalFiles)
	require.NoError(t, err)
	for _, state := range []string{"absent", "empty", "zero", "exact max", "writer overflow", "registry overflow", "retry overflow", "future", "empty epoch"} {
		t.Run(state, func(t *testing.T) {
			meta := func(epoch string) *management.DiagnosticCounterMetadata {
				if state == "absent" {
					return nil
				}
				if state == "empty" {
					return &management.DiagnosticCounterMetadata{}
				}
				value := &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: epoch}
				if state == "future" {
					value.Version = 2
				}
				if state == "empty epoch" {
					value.CounterEpoch = ""
				}
				value.CountersSaturated = state == epoch+" overflow"
				return value
			}
			retry := &management.SIPRetryTelemetry{Counters: meta("retry")}
			pcap := &management.PcapWriterTelemetry{ActiveWriters: 7, Tombstones: 8, WriterCounters: meta("writer"), LifecycleCounters: meta("registry")}
			if state == "exact max" || state == "writer overflow" || state == "registry overflow" || state == "retry overflow" {
				retry.RetriesSeen = math.MaxUint64
				pcap.ProtocolFinalizations = math.MaxUint64
				pcap.TombstoneCapacityEvictions = math.MaxUint64
			}
			hunter := &management.ConnectedHunter{HunterId: "tap-local", Stats: &management.HunterStats{CounterEpoch: "capture", CountersSaturated: proto.Bool(false), PcapWriter: pcap}}
			status := &management.StatusResponse{Hunters: []*management.ConnectedHunter{hunter}, ProcessorStats: &management.ProcessorStats{SipRetry: retry, PcapWriter: pcap}}
			topology := &management.TopologyResponse{Processor: &management.ProcessorNode{SipRetry: retry, PcapWriter: pcap, Hunters: []*management.ConnectedHunter{hunter}, DownstreamProcessors: []*management.ProcessorNode{{SipRetry: retry, PcapWriter: pcap}}}}
			for _, message := range []proto.Message{status, topology, &management.ProcessorHeartbeat{SipRetry: retry, PcapWriter: pcap}} {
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
			valid := state != "absent" && state != "empty" && state != "future" && state != "empty epoch"
			require.Equal(t, valid, ValidMetadata(retry.Counters))
			require.Equal(t, valid, ValidMetadata(pcap.WriterCounters))
			require.Equal(t, valid, ValidMetadata(pcap.LifecycleCounters))
			require.False(t, hunter.Stats.GetCountersSaturated(), "component overflow never borrows capture scope")
			require.EqualValues(t, 7, pcap.ActiveWriters)
			require.EqualValues(t, 8, pcap.Tombstones)
		})
	}
}
