package processorcount

import (
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

func TestLISourceCountersLegacyReaderPreservesMetadataAndSourceEpochs(t *testing.T) {
	description := protodesc.ToFileDescriptorProto(management.File_management_proto)
	for _, message := range description.MessageType {
		if message.GetName() != "LIEncodingStats" {
			continue
		}
		var fields []*descriptorpb.FieldDescriptorProto
		for _, field := range message.Field {
			if field.GetNumber() != 19 {
				fields = append(fields, field)
			}
		}
		message.Field = fields
	}
	legacy, err := protodesc.NewFile(description, protoregistry.GlobalFiles)
	require.NoError(t, err)
	fields := legacy.Messages().ByName("LIEncodingStats").Fields()
	require.Nil(t, fields.ByNumber(19))
	require.EqualValues(t, 16, fields.ByName("diagnostic_counters").Number())
	require.EqualValues(t, 17, fields.ByName("direction_counters").Number())
	require.EqualValues(t, 18, fields.ByName("inherited_counters").Number())
	for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "overflow", "shared overflow"} {
		t.Run(state, func(t *testing.T) {
			metadata := &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "native-run"}
			switch state {
			case "absent":
				metadata = nil
			case "empty":
				metadata = &management.DiagnosticCounterMetadata{}
			case "empty epoch":
				metadata.CounterEpoch = ""
			case "future":
				metadata.Version, metadata.CountersSaturated = 99, true
			case "overflow", "shared overflow":
				metadata.CountersSaturated = true
			}
			unknown := protowire.AppendVarint(protowire.AppendTag(nil, 101, protowire.VarintType), 7)
			if metadata != nil {
				metadata.ProtoReflect().SetUnknown(append([]byte(nil), unknown...))
			}
			var count uint64
			if state == "exact maximum" || state == "overflow" {
				count = math.MaxUint64
			}
			e := &management.LIEncodingStats{SourceCounters: metadata, RtpOwnershipUnresolved: count, RtpOwnershipAmbiguous: count, IdentityInheritanceSuppressed: count,
				DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "process"}, DirectionCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "resolver"}, InheritedCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "manager"},
				X2Encoded: 3, DirectionResolvedMedia: 5, InheritedProvenanceRejected: 7}
			e.ProtoReflect().SetUnknown(append([]byte(nil), unknown...))
			r := &management.StatusResponse{ProcessorStats: &management.ProcessorStats{LiEncoding: e}, Hunters: []*management.ConnectedHunter{
				{HunterId: "native", Stats: &management.HunterStats{CounterEpoch: "native-run", CountersSaturated: proto.Bool(state == "overflow" || state == "shared overflow"), PacketsCaptured: 11}},
				{HunterId: "remote", Stats: &management.HunterStats{CounterEpoch: "remote-run", CountersSaturated: proto.Bool(false), PacketsCaptured: 13}},
			}}
			wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
			require.NoError(t, err)
			old := dynamicpb.NewMessage(legacy.Messages().ByName("StatusResponse"))
			require.NoError(t, proto.Unmarshal(wire, old))
			retained, err := proto.MarshalOptions{Deterministic: true}.Marshal(old)
			require.NoError(t, err)
			require.Equal(t, wire, retained)
			var restored management.StatusResponse
			require.NoError(t, proto.Unmarshal(retained, &restored))
			require.True(t, proto.Equal(r, &restored))
			require.Equal(t, state == "zero" || state == "exact maximum" || state == "overflow" || state == "shared overflow", ValidMetadata(restored.ProcessorStats.LiEncoding.SourceCounters))
			require.Equal(t, "native-run", restored.Hunters[0].Stats.CounterEpoch)
			require.Equal(t, "remote-run", restored.Hunters[1].Stats.CounterEpoch)
			require.Equal(t, state == "overflow" || state == "shared overflow", restored.Hunters[0].Stats.GetCountersSaturated())
			require.False(t, restored.Hunters[1].Stats.GetCountersSaturated())
			for _, m := range []*management.DiagnosticCounterMetadata{restored.ProcessorStats.LiEncoding.DiagnosticCounters, restored.ProcessorStats.LiEncoding.DirectionCounters, restored.ProcessorStats.LiEncoding.InheritedCounters} {
				require.True(t, ValidMetadata(m))
				require.False(t, m.CountersSaturated)
			}
		})
	}
}
