//go:build processor || tap || all

package processor

import (
	"encoding/json"
	"math"
	"path/filepath"
	"sync"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/statusclient"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestForwardingCountersProcessorStatusTopologyAndReplacement(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "forwarding-status", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	initial := p.statsCollector.GetProto().UpstreamRoute.ForwardingCounters
	require.True(t, processorcount.ValidForwarding(initial))
	require.False(t, p.statsCollector.GetProto().UpstreamRoute.Configured)
	require.NotEqual(t, initial.CounterEpoch, p.packetWorkSnapshot().CounterEpoch)
	p.forwardingCounters.RecordPacketDrops(math.MaxUint64, math.MaxUint64)
	p.forwardingCounters.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_ANALYSIS, math.MaxUint64)
	check := func() *management.ForwardingCounters {
		t.Helper()
		response, err := p.GetHunterStatus(t.Context(), &management.StatusRequest{})
		require.NoError(t, err)
		route := response.ProcessorStats.UpstreamRoute
		counters := route.ForwardingCounters
		require.Equal(t, counters.DroppedBatchAttempts, route.DroppedBatches)
		require.Equal(t, counters.DroppedPacketProducts, route.DroppedPackets)
		topology, err := p.GetTopology(t.Context(), &management.TopologyRequest{})
		require.NoError(t, err)
		require.True(t, proto.Equal(counters, topology.Processor.ForwardingCounters))
		statusJSON, err := statusclient.StatusResponseToJSON(response, false)
		require.NoError(t, err)
		topologyJSON, err := statusclient.TopologyToJSON(topology, false)
		require.NoError(t, err)
		for _, encoded := range [][]byte{statusJSON, topologyJSON} {
			var decoded struct {
				Counters *management.ForwardingCounters `json:"forwarding_counters"`
			}
			require.NoError(t, json.Unmarshal(encoded, &decoded))
			require.True(t, proto.Equal(counters, decoded.Counters))
		}
		require.Zero(t, response.ProcessorStats.TotalPacketsReceived)
		require.Zero(t, response.ProcessorStats.TotalPacketsForwarded)
		require.Empty(t, response.Hunters, "forwarding observations never invent a capture or registration")
		return counters
	}
	exact := check()
	require.False(t, exact.DroppedBatchAttemptsSaturated)
	require.False(t, exact.DroppedPacketProductsSaturated)
	require.False(t, exact.AnalysisEventLossSaturated)
	p.forwardingCounters.RecordPacketDrops(1, 0)
	p.forwardingCounters.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_ANALYSIS, 1)
	overflow := check()
	require.True(t, overflow.DroppedBatchAttemptsSaturated)
	require.False(t, overflow.DroppedPacketProductsSaturated)
	require.True(t, overflow.AnalysisEventLossSaturated)
	for range 2 {
		// Recreated managers share the processor owner; no transport is started.
		manager := upstream.NewManager(upstream.Config{ForwardingCounters: p.forwardingCounters}, &p.packetsForwarded)
		p.upstreamManager = manager
		require.Equal(t, initial.CounterEpoch, manager.ForwardingCounters().CounterEpoch)
		require.True(t, proto.Equal(overflow, check()))
		manager.Disconnect()
		p.upstreamManager = nil
	}
	require.True(t, proto.Equal(overflow, check()), "absence of an active route cannot erase prior observations")
	require.Zero(t, initial.DroppedBatchAttempts, "earlier observations remain detached")
	overflow.CounterEpoch = "changed"
	require.Equal(t, initial.CounterEpoch, p.forwardingSnapshot().CounterEpoch)
	other, err := newTestProcessor(t, Config{ProcessorID: "forwarding-restart", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	require.NotEqual(t, initial.CounterEpoch, other.forwardingSnapshot().CounterEpoch)
	require.Zero(t, other.forwardingSnapshot().DroppedBatchAttempts)
	require.Nil(t, (&Processor{}).forwardingSnapshot(), "status never creates an epoch")
}

func TestForwardingCountersLegacyMirrorsConcurrentBarrier(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "forwarding-barrier", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	p.forwardingCounters.RecordPacketDrops(math.MaxUint64-10, math.MaxUint64-10)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 100 {
				p.forwardingCounters.RecordPacketDrops(1, 1)
			}
		})
	}
	for range 1000 {
		route := p.statsCollector.GetProto().UpstreamRoute
		require.Equal(t, route.ForwardingCounters.DroppedBatchAttempts, route.DroppedBatches)
		require.Equal(t, route.ForwardingCounters.DroppedPacketProducts, route.DroppedPackets)
		require.Equal(t, route.DroppedBatches, route.DroppedPackets)
		if route.ForwardingCounters.DroppedBatchAttemptsSaturated {
			require.Equal(t, uint64(math.MaxUint64), route.DroppedBatches)
		}
		if route.ForwardingCounters.DroppedPacketProductsSaturated {
			require.Equal(t, uint64(math.MaxUint64), route.DroppedPackets)
		}
	}
	wg.Wait()
	require.True(t, p.forwardingSnapshot().DroppedBatchAttemptsSaturated)
	require.True(t, p.forwardingSnapshot().DroppedPacketProductsSaturated)
}

func TestForwardingCountersNativeEventOverflowSurvivesAbsentRouter(t *testing.T) {
	for _, kind := range []eventsv1.LossKind{eventsv1.LossKind_LOSS_KIND_CAPTURE, eventsv1.LossKind_LOSS_KIND_ANALYSIS, eventsv1.LossKind_LOSS_KIND_DISPATCH, eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT, eventsv1.LossKind_LOSS_KIND_TRANSPORT} {
		t.Run(kind.String(), func(t *testing.T) {
			local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{filepath.Join(t.TempDir(), "unopened.pcap")}})
			t.Cleanup(func() { require.Error(t, local.Start(t.Context())) })
			p := &Processor{packetSource: local, config: Config{ProcessorID: "tap"}, sessionOutputManager: newSessionOutputManager(nil, nil), forwardingCounters: processorcount.NewForwardingCounters()}
			epoch := local.Stats().CounterEpoch
			p.forwardingCounters.RecordPacketDrops(math.MaxUint64, math.MaxUint64)
			p.forwardingCounters.RecordPacketDrops(1, 1)
			require.False(t, p.SynthesizeVirtualHunter().Stats.GetCountersSaturated(), "packet-drop overflow is not capture overflow")
			p.forwardingCounters.RecordEventLoss(kind, math.MaxUint64)
			require.False(t, p.SynthesizeVirtualHunter().Stats.GetCountersSaturated(), "exact maximum is not overflow")
			p.forwardingCounters.RecordEventLoss(kind, 1)
			stats := p.SynthesizeVirtualHunter().Stats
			require.True(t, stats.GetCountersSaturated())
			require.Equal(t, epoch, stats.CounterEpoch)
			require.Zero(t, stats.PacketsCaptured)
			require.True(t, p.forwardingEventLosses().CountersSaturated)
			p.forwardingCounters.RecordEventLoss(kind, 0)
			require.True(t, p.SynthesizeVirtualHunter().Stats.GetCountersSaturated())
			require.Nil(t, p.SynthesizeVirtualHunter().PacketReceiptCounters)
		})
	}
}

func TestVIFInjectionErrorOverflowKeepsActualRejectionAndAlternate(t *testing.T) {
	p := duplicateTestProcessor(t, true)
	p.config.VirtualInterfaceType = "tun"
	vif := &duplicateVirtualInterface{fail: true}
	p.vifManager = vif
	observer := p.subscriberManager.Add("forwarding-counter-observer")
	raw := duplicateTestPacket(t)
	p.vifInjectionErrors.Store(math.MaxUint64 - 1)
	p.processBatch(duplicateTestBatch(t, "a", raw))
	require.Equal(t, uint64(math.MaxUint64), p.vifInjectionErrors.Load())
	require.False(t, p.vifInjectionErrorsSaturated.Load())
	p.processBatch(duplicateTestBatch(t, "b", raw))
	require.Equal(t, uint64(math.MaxUint64), p.vifInjectionErrors.Load())
	require.True(t, p.vifInjectionErrorsSaturated.Load())
	vif.fail = false
	p.processBatch(duplicateTestBatch(t, "c", raw))
	require.Len(t, vif.packets, 1)
	require.Len(t, observer, 1, "monitor acceptance remains independent")
	require.True(t, p.vifInjectionErrorsSaturated.Load())
	require.Zero(t, p.forwardingSnapshot().DroppedBatchAttempts)
}
