package statusclient

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func liDeliveryCountersFixture() *management.LIDeliveryStats {
	return &management.LIDeliveryStats{
		DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "client"},
		QueueDepth:         3, QueueBytes: 5, PhysicalQueueBytes: 7, ReservedMemoryBytes: 11,
		DroppedByReason: map[string]uint64{"overflow": 13}, DroppedBytesByReason: map[string]uint64{"overflow": 17},
		X2Journal: &management.LIJournalStats{Bytes: 19, Pending: 23, Storage: &management.StorageStatus{Mode: "encrypted", State: "ready"}},
		X3Journal: &management.LIJournalStats{Bytes: 29, Held: 31, Retained: 37},
		Destinations: map[string]*management.LIDestinationDeliveryStats{
			"known": {DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "queue"}, X2QueueDepth: 41, X3QueueDepth: 43, X2QueueBytes: 47, X3InFlightBytes: 53,
				DroppedByReason: map[string]uint64{"expired": 59}, DroppedBytesByReason: map[string]uint64{"expired": 61},
				X2Keepalive: &management.LIInterfaceKeepaliveStats{Enabled: true, Acknowledged: 67}, X3Keepalive: &management.LIInterfaceKeepaliveStats{Sent: 71}},
			"legacy": {X2QueueDepth: 73},
			"future": {DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 99, CounterEpoch: "future-queue", CountersSaturated: true}, X3QueueDepth: 79},
		},
	}
}

func TestLIDeliveryCountersJSONIndependentOwners(t *testing.T) {
	for _, state := range []string{"absent", "client absent", "queue absent", "empty", "empty epoch", "future", "zero", "exact maximum", "client overflow", "queue overflow"} {
		t.Run(state, func(t *testing.T) {
			value := liDeliveryCountersFixture()
			metadata := []*management.DiagnosticCounterMetadata{value.DiagnosticCounters, value.Destinations["known"].DiagnosticCounters}
			for _, m := range metadata {
				switch state {
				case "empty":
					m.Version, m.CounterEpoch = 0, ""
				case "empty epoch":
					m.CounterEpoch = ""
				case "future":
					m.Version = 99
				}
			}
			if state == "absent" {
				value.DiagnosticCounters, value.Destinations["known"].DiagnosticCounters = nil, nil
			}
			if state == "client absent" {
				value.DiagnosticCounters = nil
			}
			if state == "queue absent" {
				value.Destinations["known"].DiagnosticCounters = nil
			}
			if state == "client overflow" {
				value.DiagnosticCounters.CountersSaturated = true
			}
			if state == "queue overflow" {
				value.Destinations["known"].DiagnosticCounters.CountersSaturated = true
			}
			if state == "exact maximum" || state == "client overflow" || state == "queue overflow" {
				value.X2EnqueueCalls, value.X3EnqueueCalls, value.X2Written, value.X3Written = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
				value.X2Dropped, value.X3Dropped, value.Retries, value.DroppedBytes = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
				value.UncertainWrites, value.UncertainBytes = math.MaxUint64, math.MaxUint64
				d := value.Destinations["known"]
				d.X2Written, d.X3Written, d.X2Dropped, d.X3Dropped, d.Retries, d.DroppedBytes, d.X3Expired, d.UncertainWrites, d.UncertainBytes = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
			}
			value.Destinations["nil"] = nil
			for _, pretty := range []bool{false, true} {
				body, err := StatusResponseToJSON(&management.StatusResponse{ProcessorStats: &management.ProcessorStats{LiDelivery: value}}, pretty)
				require.NoError(t, err)
				var result StatusJSON
				require.NoError(t, json.Unmarshal(body, &result))
				require.True(t, proto.Equal(value, result.LIDelivery))
				valid := state == "zero" || state == "exact maximum" || state == "client overflow" || state == "queue overflow"
				require.Equal(t, valid || state == "queue absent", processorcount.ValidMetadata(result.LIDelivery.DiagnosticCounters))
				require.Equal(t, valid || state == "client absent", processorcount.ValidMetadata(result.LIDelivery.Destinations["known"].DiagnosticCounters))
				require.Equal(t, state == "client overflow", result.LIDelivery.GetDiagnosticCounters().GetCountersSaturated())
				require.Equal(t, state == "queue overflow", result.LIDelivery.Destinations["known"].GetDiagnosticCounters().GetCountersSaturated())
				require.Nil(t, result.LIDelivery.Destinations["legacy"].DiagnosticCounters)
				require.False(t, processorcount.ValidMetadata(result.LIDelivery.Destinations["future"].DiagnosticCounters))
				require.True(t, result.LIDelivery.Destinations["future"].DiagnosticCounters.CountersSaturated)
				// Protobuf maps canonically clone nil messages as empty values;
				// neither representation may acquire measured-zero qualification.
				require.Nil(t, result.LIDelivery.Destinations["nil"].GetDiagnosticCounters())
				require.Zero(t, result.LIDelivery.Destinations["nil"].GetQueueDepth())
				require.EqualValues(t, 3, result.LIDelivery.QueueDepth)
				require.EqualValues(t, 53, result.LIDelivery.Destinations["known"].X3InFlightBytes)
				require.EqualValues(t, 23, result.LIDelivery.X2Journal.Pending)
				require.EqualValues(t, 67, result.LIDelivery.Destinations["known"].X2Keepalive.Acknowledged)
			}
		})
	}
}

func TestLIDeliveryCountersJSONNilAvailability(t *testing.T) {
	for _, response := range []*management.StatusResponse{nil, {}, {ProcessorStats: &management.ProcessorStats{}}} {
		for _, pretty := range []bool{false, true} {
			body, err := StatusResponseToJSON(response, pretty)
			require.NoError(t, err)
			require.NotContains(t, string(body), "li_delivery")
		}
	}
	value := liDeliveryCountersFixture()
	value.Destinations = nil
	body, err := StatusResponseToJSON(&management.StatusResponse{ProcessorStats: &management.ProcessorStats{LiDelivery: value}}, false)
	require.NoError(t, err)
	var result StatusJSON
	require.NoError(t, json.Unmarshal(body, &result))
	require.True(t, proto.Equal(value, result.LIDelivery))
	require.Nil(t, cloneLIDeliveryStats(nil))
}

func TestLIDeliveryCountersClonePreservesUnknownAndDetachesBothDirections(t *testing.T) {
	value := liDeliveryCountersFixture()
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 100, protowire.VarintType), 7)
	for _, message := range []proto.Message{value, value.DiagnosticCounters, value.X2Journal, value.X2Journal.Storage, value.X3Journal, value.Destinations["known"], value.Destinations["known"].DiagnosticCounters, value.Destinations["known"].X2Keepalive, value.Destinations["known"].X3Keepalive} {
		message.ProtoReflect().SetUnknown(append([]byte(nil), unknown...))
	}
	value.DiagnosticCounters.Version = 99
	value.Destinations["known"].DiagnosticCounters.Version = 98
	baseline := proto.Clone(value).(*management.LIDeliveryStats)
	copy := cloneLIDeliveryStats(value)
	require.True(t, proto.Equal(baseline, copy))
	value.DiagnosticCounters.CounterEpoch = "source-client"
	value.Destinations["known"].DiagnosticCounters.CounterEpoch = "source-queue"
	value.DroppedByReason["overflow"], value.DroppedBytesByReason["overflow"] = 101, 103
	value.Destinations["known"].DroppedByReason["expired"], value.Destinations["known"].DroppedBytesByReason["expired"] = 107, 109
	value.X2Journal.Storage.State, value.X3Journal.Held = "source", 113
	value.Destinations["known"].X2Keepalive.Acknowledged, value.Destinations["known"].X3Keepalive.Sent = 127, 131
	for _, message := range []proto.Message{value, value.DiagnosticCounters, value.X2Journal, value.X2Journal.Storage, value.X3Journal, value.Destinations["known"], value.Destinations["known"].DiagnosticCounters, value.Destinations["known"].X2Keepalive, value.Destinations["known"].X3Keepalive} {
		// Mutate the original bytes themselves, rather than only replacing them.
		message.ProtoReflect().GetUnknown()[len(unknown)-1] = 9
	}
	delete(value.Destinations, "legacy")
	require.True(t, proto.Equal(baseline, copy), "whole future snapshot and all unknown backing must detach")
	sourceAfter := proto.Clone(value)
	copy.DiagnosticCounters.CounterEpoch = "copy-client"
	copy.Destinations["known"].DiagnosticCounters.CounterEpoch = "copy-queue"
	copy.DroppedByReason["overflow"], copy.DroppedBytesByReason["overflow"] = 137, 139
	copy.Destinations["known"].DroppedByReason["expired"], copy.Destinations["known"].DroppedBytesByReason["expired"] = 149, 151
	copy.X2Journal.Storage.State, copy.X3Journal.Held = "copy", 157
	copy.Destinations["known"].X2Keepalive.Acknowledged, copy.Destinations["known"].X3Keepalive.Sent = 163, 167
	copy.ProtoReflect().GetUnknown()[len(unknown)-1] = 11
	copy.Destinations["future"].DiagnosticCounters.ProtoReflect().SetUnknown(unknown)
	delete(copy.Destinations, "future")
	require.True(t, proto.Equal(sourceAfter, value), "mutating clone maps and nested messages cannot alter source")
}
