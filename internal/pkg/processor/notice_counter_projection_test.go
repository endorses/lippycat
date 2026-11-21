//go:build processor || tap || all

package processor

import (
	"context"
	"encoding/json"
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestNoticeCountersActualRuntimeCommandLogDispatcherStatus(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "notice-counters", ListenAddr: "127.0.0.1:0", EventAnalysis: dnsNoticeIntegrationPolicy(), EventQueueSize: 64,
		LogConfig:             &StructuredLogConfig{Enabled: true, Directory: t.TempDir(), Format: "json", Streams: []string{"notice"}, QueueSize: 64},
		CommandExecutorConfig: &CommandExecutorConfig{TunnelingCommand: "true", DryRun: true},
	})
	require.NoError(t, err)
	require.NoError(t, p.logSink.Start(t.Context()))
	require.NoError(t, p.noticeCommands.Start(t.Context()))
	require.NoError(t, p.eventDispatcher.Start(t.Context()))
	initial := p.dnsNoticeStatusProto()
	epochs := map[string]bool{}
	for _, m := range []*management.DiagnosticCounterMetadata{initial.RuntimeCounters, initial.CommandCounters, initial.LogCounters, initial.DispatcherCounters} {
		require.True(t, processorcount.ValidMetadata(m))
		require.False(t, m.CountersSaturated)
		require.False(t, epochs[m.CounterEpoch])
		epochs[m.CounterEpoch] = true
		require.NotEqual(t, p.noticeGeneration, m.CounterEpoch, "diagnostic epochs never borrow action authority")
	}
	p.emitProtocolEventsWithScope("edge", "session", "capture", []*data.CapturedPacket{dnsNoticeIntegrationPacket(t, 0), dnsNoticeIntegrationPacket(t, time.Second)})
	require.NoError(t, p.eventDispatcher.Flush(t.Context()))
	require.NoError(t, p.noticeCommands.Flush(t.Context()))
	check := func() *management.DNSNoticeStats {
		t.Helper()
		response, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		got := response.ProcessorStats.DnsNotices
		require.NotNil(t, got)
		require.True(t, proto.Equal(initial.RuntimeCounters, got.RuntimeCounters))
		require.True(t, proto.Equal(initial.CommandCounters, got.CommandCounters))
		require.True(t, proto.Equal(initial.LogCounters, got.LogCounters))
		require.True(t, proto.Equal(initial.DispatcherCounters, got.DispatcherCounters))
		encoded, err := statusclient.StatusResponseToJSON(response, false)
		require.NoError(t, err)
		var decoded struct {
			Notices *management.DNSNoticeStats `json:"dns_notices"`
		}
		require.NoError(t, json.Unmarshal(encoded, &decoded))
		require.True(t, proto.Equal(got, decoded.Notices))
		return got
	}
	first := check()
	require.EqualValues(t, 1, first.Emitted)
	require.EqualValues(t, 1, first.Suppressed)
	require.EqualValues(t, 1, first.CommandCompleted)
	require.Zero(t, first.CommandQueued)
	require.EqualValues(t, 1, first.CommandIdentities)
	require.EqualValues(t, 1, p.logSink.Stats().Written)
	require.NoError(t, p.resetEventAnalysis())
	p.eventRuntime.EOF()
	after := check()
	require.Equal(t, first.Emitted, after.Emitted)
	require.Equal(t, first.Suppressed, after.Suppressed)
	after.RuntimeCounters.CounterEpoch = "caller-mutated"
	require.Equal(t, initial.RuntimeCounters.CounterEpoch, p.dnsNoticeStatusProto().RuntimeCounters.CounterEpoch)
	// A refused local action and refused dispatcher enqueue retain the runtime
	// epoch and count their existing observation boundaries independently.
	require.NoError(t, p.noticeCommands.Close(context.Background()))
	require.NoError(t, p.eventDispatcher.Close(context.Background()))
	p.emitProtocolEventsWithScope("edge", "session", "capture", []*data.CapturedPacket{dnsNoticeIntegrationPacket(t, 2*time.Second)})
	final := p.dnsNoticeStatusProto()
	require.Equal(t, initial.RuntimeCounters.CounterEpoch, final.RuntimeCounters.CounterEpoch)
	require.EqualValues(t, 2, final.Emitted)
	require.EqualValues(t, 1, final.Dropped)
	require.EqualValues(t, 1, final.ActionDropped)
	require.EqualValues(t, 1, final.CommandDropped)
	require.False(t, final.RuntimeCounters.CountersSaturated)
	require.False(t, final.DispatcherCounters.CountersSaturated)
}

func TestNoticeCountersRuntimeProjectionUnavailableMaximumAndIndependentMarkers(t *testing.T) {
	p := &Processor{config: Config{EventAnalysis: dnsNoticeIntegrationPolicy()}}
	require.Nil(t, p.dnsNoticeStatusProto().RuntimeCounters)
	for _, overflow := range []bool{false, true} {
		p.finalEventStats = eventanalysis.Stats{CounterEpoch: "runtime", OwnedCountersSaturated: overflow, RetentionCountersSaturated: true, AssociationCountersSaturated: true,
			DNSNotices: math.MaxUint64, DNSSuppressed: math.MaxUint64, DNSNoticeDropped: math.MaxUint64, DNSActionDropped: math.MaxUint64}
		got := p.dnsNoticeStatusProto()
		require.Equal(t, "runtime", got.RuntimeCounters.CounterEpoch)
		require.Equal(t, overflow, got.RuntimeCounters.CountersSaturated)
		require.Equal(t, uint64(math.MaxUint64), got.Emitted)
		require.Equal(t, uint64(math.MaxUint64), got.Suppressed)
		require.Equal(t, uint64(math.MaxUint64), got.Dropped)
		require.Equal(t, uint64(math.MaxUint64), got.ActionDropped)
		require.Nil(t, got.CommandCounters)
		require.Nil(t, got.LogCounters)
		require.Nil(t, got.DispatcherCounters)
		got.RuntimeCounters.CountersSaturated = !overflow
		require.Equal(t, overflow, p.GetNoticeStats().CountersSaturated)
	}
	p.finalEventStats = eventanalysis.Stats{CounterEpoch: "replacement"}
	zero := p.dnsNoticeStatusProto()
	require.Equal(t, "replacement", zero.RuntimeCounters.CounterEpoch)
	require.False(t, zero.RuntimeCounters.CountersSaturated)
	require.Zero(t, zero.Emitted)
	p.config.EventAnalysis = nil
	require.Nil(t, p.dnsNoticeStatusProto())
}
