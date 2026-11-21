package statusclient

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func noticeDiagnosticJSONFixture() *management.DNSNoticeStats {
	return &management.DNSNoticeStats{
		RuntimeCounters:    &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "runtime"},
		CommandCounters:    &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "command"},
		LogCounters:        &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "log"},
		DispatcherCounters: &management.DiagnosticCounterMetadata{Version: 1, CounterEpoch: "dispatcher"},
		CommandQueued:      3, CommandIdentities: 5,
	}
}

func TestNoticeDiagnosticJSONKeepsFourIndependentOwnersAndClearsUnavailable(t *testing.T) {
	for _, state := range []string{"absent", "empty", "future", "zero", "maximum", "runtime overflow", "command overflow", "log overflow", "dispatcher overflow"} {
		t.Run(state, func(t *testing.T) {
			value := noticeDiagnosticJSONFixture()
			metadata := []*management.DiagnosticCounterMetadata{value.RuntimeCounters, value.CommandCounters, value.LogCounters, value.DispatcherCounters}
			if state == "maximum" || strings.HasSuffix(state, " overflow") {
				value.Emitted, value.Suppressed, value.Dropped, value.ActionDropped = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
				value.CommandCompleted, value.CommandFailed, value.CommandDropped, value.CommandDuplicate, value.CommandIgnored = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
				value.LogDropped, value.LogErrors, value.DispatcherSinkDropped, value.DispatcherSinkErrors = math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64
			}
			for _, m := range metadata {
				m.CountersSaturated = state == m.CounterEpoch+" overflow"
				if state == "empty" {
					m.CounterEpoch = ""
				}
				if state == "future" {
					m.Version = 99
				}
			}
			if state == "absent" {
				value.RuntimeCounters, value.CommandCounters, value.LogCounters, value.DispatcherCounters = nil, nil, nil, nil
			}
			response := &management.StatusResponse{ProcessorStats: &management.ProcessorStats{DnsNotices: value}}
			encoded, err := StatusResponseToJSON(response, false)
			require.NoError(t, err)
			var result StatusJSON
			require.NoError(t, json.Unmarshal(encoded, &result))
			require.True(t, proto.Equal(value, result.DNSNotices))
			require.EqualValues(t, 3, result.DNSNotices.CommandQueued)
			require.EqualValues(t, 5, result.DNSNotices.CommandIdentities)
			response.ProcessorStats.DnsNotices = nil
			encoded, err = StatusResponseToJSON(response, false)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "dns_notices")
			response.ProcessorStats = nil
			encoded, err = StatusResponseToJSON(response, false)
			require.NoError(t, err)
			require.NotContains(t, string(encoded), "dns_notices")
		})
	}
}

func TestNoticeDiagnosticCloneDetachesWholeFutureSnapshot(t *testing.T) {
	value := noticeDiagnosticJSONFixture()
	unknown := protowire.AppendVarint(protowire.AppendTag(nil, 100, protowire.VarintType), 7)
	value.ProtoReflect().SetUnknown(unknown)
	for _, m := range []*management.DiagnosticCounterMetadata{value.RuntimeCounters, value.CommandCounters, value.LogCounters, value.DispatcherCounters} {
		m.Version = 99
		m.ProtoReflect().SetUnknown(unknown)
	}
	copy := cloneDNSNoticeStats(value)
	require.True(t, proto.Equal(value, copy))
	for _, m := range []*management.DiagnosticCounterMetadata{value.RuntimeCounters, value.CommandCounters, value.LogCounters, value.DispatcherCounters} {
		m.CounterEpoch = "changed"
		m.CountersSaturated = true
		m.ProtoReflect().SetUnknown(nil)
	}
	value.ProtoReflect().SetUnknown(nil)
	value.CommandQueued, value.CommandIgnored = 99, 99
	require.Equal(t, unknown, []byte(copy.ProtoReflect().GetUnknown()))
	for i, m := range []*management.DiagnosticCounterMetadata{copy.RuntimeCounters, copy.CommandCounters, copy.LogCounters, copy.DispatcherCounters} {
		require.Equal(t, []string{"runtime", "command", "log", "dispatcher"}[i], m.CounterEpoch)
		require.EqualValues(t, 99, m.Version)
		require.False(t, m.CountersSaturated)
		require.Equal(t, unknown, []byte(m.ProtoReflect().GetUnknown()))
	}
	require.EqualValues(t, 3, copy.CommandQueued)
	require.Zero(t, copy.CommandIgnored)
	require.Nil(t, cloneDNSNoticeStats(nil))
}
