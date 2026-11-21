package processorcount

import (
	"math"
	"strings"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestNoticeDiagnosticsLegacyReaderRetainsIndependentCounterMetadata(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	for _, message := range description.MessageType {
		if message.GetName() != "DNSNoticeStats" {
			continue
		}
		var fields []*descriptorpb.FieldDescriptorProto
		for _, field := range message.Field {
			if field.GetNumber() < 16 || field.GetNumber() > 20 {
				fields = append(fields, field)
			}
		}
		message.Field = fields
	}
	legacy, err := protodesc.NewFile(description, protoregistry.GlobalFiles)
	require.NoError(t, err)
	for number := 16; number <= 20; number++ {
		require.Nil(t, legacy.Messages().ByName("DNSNoticeStats").Fields().ByNumber(protoreflect.FieldNumber(number)))
	}
	for _, state := range []string{"absent", "empty", "zero", "maximum", "runtime overflow", "command overflow", "log overflow", "dispatcher overflow", "future", "empty epoch"} {
		t.Run(state, func(t *testing.T) {
			metadata := func(owner string) *management.DiagnosticCounterMetadata {
				if state == "absent" {
					return nil
				}
				if state == "empty" {
					return &management.DiagnosticCounterMetadata{}
				}
				m := &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: owner, CountersSaturated: state == owner+" overflow"}
				if state == "future" {
					m.Version = 99
				}
				if state == "empty epoch" {
					m.CounterEpoch = ""
				}
				return m
			}
			notices := &management.DNSNoticeStats{
				RuntimeCounters: metadata("runtime"), CommandCounters: metadata("command"),
				LogCounters: metadata("log"), DispatcherCounters: metadata("dispatcher"),
				CommandQueued: 3, CommandIdentities: 5, CommandIgnored: 7,
			}
			if state == "maximum" || strings.HasSuffix(state, " overflow") {
				notices.Emitted, notices.Suppressed, notices.Dropped, notices.ActionDropped = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
				notices.CommandCompleted, notices.CommandFailed, notices.CommandDropped, notices.CommandDuplicate, notices.CommandIgnored = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
				notices.LogDropped, notices.LogErrors, notices.DispatcherSinkDropped, notices.DispatcherSinkErrors = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
			}
			source := &management.ConnectedHunter{Stats: &management.HunterStats{CounterEpoch: "capture", CountersSaturated: proto.Bool(false), PacketsCaptured: 11}}
			message := &management.StatusResponse{ProcessorStats: &management.ProcessorStats{DnsNotices: notices,
				PacketWorkCounters: &management.PacketWorkCounters{Version: 1, CounterEpoch: "work", ProcessedPacketProducts: 13}}, Hunters: []*management.ConnectedHunter{source}}
			wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
			require.NoError(t, err)
			older := dynamicpb.NewMessage(legacy.Messages().ByName("StatusResponse"))
			require.NoError(t, proto.Unmarshal(wire, older))
			retained, err := proto.MarshalOptions{Deterministic: true}.Marshal(older)
			require.NoError(t, err)
			require.Equal(t, wire, retained, "older readers must retain additive owner metadata and command_ignored")
			var restored management.StatusResponse
			require.NoError(t, proto.Unmarshal(retained, &restored))
			require.True(t, proto.Equal(message, &restored))
			valid := state != "absent" && state != "empty" && state != "future" && state != "empty epoch"
			for i, m := range []*management.DiagnosticCounterMetadata{notices.RuntimeCounters, notices.CommandCounters, notices.LogCounters, notices.DispatcherCounters} {
				require.Equal(t, valid, ValidMetadata(m))
				require.Equal(t, state == []string{"runtime overflow", "command overflow", "log overflow", "dispatcher overflow"}[i], m.GetCountersSaturated())
			}
			require.EqualValues(t, 3, restored.ProcessorStats.DnsNotices.CommandQueued)
			require.EqualValues(t, 5, restored.ProcessorStats.DnsNotices.CommandIdentities)
			require.Equal(t, "capture", restored.Hunters[0].Stats.CounterEpoch)
			require.False(t, restored.Hunters[0].Stats.GetCountersSaturated())
			require.Equal(t, "work", restored.ProcessorStats.PacketWorkCounters.CounterEpoch)
			require.False(t, restored.ProcessorStats.PacketWorkCounters.ProcessedSaturated)
		})
	}
}
