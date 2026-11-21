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

func connectionCounterFixture() *management.LIDeliveryStats {
	value := liDeliveryCountersFixture()
	d := value.Destinations["known"]
	d.ConnectionCounters = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "connection"}
	d.ConnectAttempts, d.ConnectFailures, d.WriteErrors = 0, 0, 0
	d.ConnectionState, d.LastConnectionError = "connected", "connection diagnostic"
	d.X2Connections, d.X3Connections = 3, 5
	for i, k := range []*management.LIInterfaceKeepaliveStats{d.X2Keepalive, d.X3Keepalive} {
		k.DiagnosticCounters = &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: []string{"x2", "x3"}[i]}
		k.Enabled = true
		k.IntervalMs = 11
		k.TimeoutMs = 13
		k.LastProbeUnixMs = 17
		k.LastAckUnixMs = 19
		k.AckAgeMs = 23
		k.ReconnectReason = "probe timeout"
		k.Sent, k.Acknowledged, k.Timeouts, k.Disconnected, k.Reconnected = 0, 0, 0, 0, 0
	}
	return value
}

func TestLIConnectionCountersJSONIndependentOwners(t *testing.T) {
	for _, state := range []string{"absent", "empty", "empty epoch", "future", "zero", "exact maximum", "connection overflow", "x2 overflow", "x3 overflow"} {
		t.Run(state, func(t *testing.T) {
			value := connectionCounterFixture()
			d := value.Destinations["known"]
			owners := []**management.DiagnosticCounterMetadata{&d.ConnectionCounters, &d.X2Keepalive.DiagnosticCounters, &d.X3Keepalive.DiagnosticCounters}
			for i, slot := range owners {
				m := *slot
				switch state {
				case "absent":
					*slot = nil
				case "empty":
					*slot = &management.DiagnosticCounterMetadata{}
				case "empty epoch":
					m.CounterEpoch = ""
				case "future":
					m.Version = 99
				case []string{"connection overflow", "x2 overflow", "x3 overflow"}[i]:
					m.CountersSaturated = true
				}
			}
			if state == "exact maximum" || state == "connection overflow" || state == "x2 overflow" || state == "x3 overflow" {
				d.ConnectAttempts, d.ConnectFailures, d.WriteErrors = math.MaxUint64, math.MaxUint64, math.MaxUint64
				for _, k := range []*management.LIInterfaceKeepaliveStats{d.X2Keepalive, d.X3Keepalive} {
					k.Sent, k.Acknowledged, k.Timeouts, k.Disconnected, k.Reconnected = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
				}
			}
			value.Destinations["other"] = &management.LIDestinationDeliveryStats{ConnectionCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "other-connection"}, X2Keepalive: &management.LIInterfaceKeepaliveStats{DiagnosticCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "other-x2"}}, X3Keepalive: &management.LIInterfaceKeepaliveStats{}}
			for _, pretty := range []bool{false, true} {
				body, err := StatusResponseToJSON(&management.StatusResponse{ProcessorStats: &management.ProcessorStats{LiDelivery: value}}, pretty)
				require.NoError(t, err)
				var result StatusJSON
				require.NoError(t, json.Unmarshal(body, &result))
				require.True(t, proto.Equal(value, result.LIDelivery))
				got := result.LIDelivery.Destinations["known"]
				valid := state != "absent" && state != "empty" && state != "empty epoch" && state != "future"
				for i, m := range []*management.DiagnosticCounterMetadata{got.ConnectionCounters, got.X2Keepalive.DiagnosticCounters, got.X3Keepalive.DiagnosticCounters} {
					require.Equal(t, valid, processorcount.ValidMetadata(m))
					require.Equal(t, state == []string{"connection overflow", "x2 overflow", "x3 overflow"}[i], m.GetCountersSaturated())
				}
				require.True(t, processorcount.ValidMetadata(result.LIDelivery.DiagnosticCounters))
				require.False(t, result.LIDelivery.DiagnosticCounters.CountersSaturated)
				require.True(t, processorcount.ValidMetadata(got.DiagnosticCounters))
				require.False(t, got.DiagnosticCounters.CountersSaturated)
				require.Nil(t, result.LIDelivery.Destinations["legacy"].ConnectionCounters)
				require.Nil(t, result.LIDelivery.Destinations["other"].X3Keepalive.DiagnosticCounters)
				require.EqualValues(t, 3, got.X2Connections)
				require.EqualValues(t, 5, got.X3Connections)
				require.Equal(t, "connected", got.ConnectionState)
				require.Equal(t, "connection diagnostic", got.LastConnectionError)
				require.EqualValues(t, 17, got.X2Keepalive.LastProbeUnixMs)
				require.EqualValues(t, 19, got.X3Keepalive.LastAckUnixMs)
				require.EqualValues(t, 23, got.X3Keepalive.AckAgeMs)
				require.Equal(t, "probe timeout", got.X2Keepalive.ReconnectReason)
			}
		})
	}
}

func TestLIConnectionCountersWholeCloneUnknownAndDetachment(t *testing.T) {
	value := connectionCounterFixture()
	d := value.Destinations["known"]
	d.ConnectionCounters.Version = 99
	d.X3Keepalive.DiagnosticCounters.Version = 98
	messages := func(v *management.LIDeliveryStats) []proto.Message {
		d := v.Destinations["known"]
		return []proto.Message{v, v.DiagnosticCounters, d, d.DiagnosticCounters, d.ConnectionCounters, d.X2Keepalive, d.X2Keepalive.DiagnosticCounters, d.X3Keepalive, d.X3Keepalive.DiagnosticCounters, v.X2Journal, v.X2Journal.Storage}
	}
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 101, protowire.VarintType), 7)
	for _, m := range messages(value) {
		m.ProtoReflect().SetUnknown(append([]byte(nil), unknown...))
	}
	baseline := proto.Clone(value)
	copy := cloneLIDeliveryStats(value)
	for _, m := range messages(value) {
		m.ProtoReflect().GetUnknown()[len(unknown)-1] = 9
	}
	d.ConnectionCounters.CounterEpoch = "mutated"
	d.X2Keepalive.DiagnosticCounters.CounterEpoch = "mutated"
	d.X3Keepalive.LastAckUnixMs = 999
	value.DroppedByReason["overflow"] = 999
	value.X2Journal.Storage.State = "changed"
	require.True(t, proto.Equal(baseline, copy))
	after := proto.Clone(value)
	for _, m := range messages(copy) {
		m.ProtoReflect().GetUnknown()[len(unknown)-1] = 11
	}
	copy.Destinations["known"].ConnectionCounters.CounterEpoch = "copy"
	copy.Destinations["known"].X3Keepalive.DiagnosticCounters.CounterEpoch = "copy"
	copy.Destinations["known"].X2Keepalive.ReconnectReason = "copy"
	delete(copy.Destinations, "legacy")
	require.True(t, proto.Equal(after, value))
	require.False(t, processorcount.ValidMetadata(copy.Destinations["known"].ConnectionCounters))
	require.False(t, processorcount.ValidMetadata(copy.Destinations["known"].X3Keepalive.DiagnosticCounters))
}
