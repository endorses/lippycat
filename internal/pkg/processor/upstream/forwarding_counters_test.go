package upstream

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func forwardingCounterBatch(products int) *data.PacketBatch {
	b := &data.PacketBatch{}
	for range products {
		b.Packets = append(b.Packets, &data.CapturedPacket{})
	}
	return b
}

func TestForwardingCountersActualQueueSendAndDiscardBoundaries(t *testing.T) {
	owner := processorcount.NewForwardingCounters()
	owner.RecordPacketDrops(math.MaxUint64-2, math.MaxUint64-5)
	m := NewManager(Config{OutboundQueueSize: 1, ForwardingCounters: owner}, nil)
	t.Cleanup(m.Disconnect)
	require.False(t, m.TryForward(forwardingCounterBatch(2)), "unavailable stream records one existing refusal")
	stream := &blockingFailingStream{detectingStream: detectingStream{release: make(chan struct{})}, err: errors.New("send failed")}
	g := startTestGeneration(m, stream, 1)
	released := false
	t.Cleanup(func() {
		if !released {
			close(stream.release)
		}
		stopTestGeneration(g)
	})
	require.True(t, m.TryForward(forwardingCounterBatch(1)))
	require.Eventually(t, func() bool { return stream.inSend.Load() == 1 }, time.Second, time.Millisecond)
	require.True(t, m.TryForward(forwardingCounterBatch(2)))
	require.False(t, m.TryForward(forwardingCounterBatch(3)), "full queue records exactly one attempt")
	exact := m.ForwardingCounters()
	require.Equal(t, uint64(math.MaxUint64), exact.DroppedBatchAttempts)
	require.Equal(t, uint64(math.MaxUint64), exact.DroppedPacketProducts)
	require.False(t, exact.DroppedBatchAttemptsSaturated)
	require.False(t, exact.DroppedPacketProductsSaturated)
	close(stream.release)
	released = true
	g.wg.Wait()
	s := m.ForwardingCounters()
	require.Equal(t, uint64(math.MaxUint64), s.DroppedBatchAttempts)
	require.Equal(t, uint64(math.MaxUint64), s.DroppedPacketProducts)
	require.True(t, s.DroppedBatchAttemptsSaturated)
	require.True(t, s.DroppedPacketProductsSaturated)
	require.Equal(t, s.DroppedBatchAttempts, m.DroppedBatches())
	require.Equal(t, s.DroppedPacketProducts, m.DroppedPackets())
	require.Equal(t, exact.CounterEpoch, s.CounterEpoch)
	require.EqualValues(t, 1, stream.sends.Load(), "only the actual failed Send runs")
	require.Zero(t, m.QueueDepth())
}

func TestForwardingCountersActualShutdownKeepsSuccessfulSendSeparate(t *testing.T) {
	m := NewManager(Config{}, nil)
	t.Cleanup(m.Disconnect)
	stream := &detectingStream{release: make(chan struct{})}
	g := startTestGeneration(m, stream, 1)
	released := false
	t.Cleanup(func() {
		if !released {
			close(stream.release)
		}
		stopTestGeneration(g)
	})
	require.True(t, m.TryForward(forwardingCounterBatch(1)))
	require.Eventually(t, func() bool { return stream.inSend.Load() == 1 }, time.Second, time.Millisecond)
	require.True(t, m.TryForward(forwardingCounterBatch(2)))
	g.cancel()
	close(stream.release)
	released = true
	g.wg.Wait()
	s := m.ForwardingCounters()
	require.EqualValues(t, 1, s.DroppedBatchAttempts)
	require.EqualValues(t, 2, s.DroppedPacketProducts)
	require.EqualValues(t, 1, stream.sends.Load())
}

func TestForwardingCountersSharedRouterReplacementAndRestart(t *testing.T) {
	owner := processorcount.NewForwardingCounters()
	config := eventDestinationConfig(t)
	config.ForwardingCounters = owner
	m := NewManager(config, nil)
	t.Cleanup(m.Disconnect)
	dir := privateUpstreamSpoolRoot(t)
	routerConfig := EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest}
	r, err := NewEventRouter(m, routerConfig)
	require.NoError(t, err)
	owner.RecordPacketDrops(math.MaxUint64, math.MaxUint64)
	owner.RecordPacketDrops(1, 1)
	require.False(t, r.Losses().CountersSaturated, "packet-drop overflow does not mark event counters")
	owner.RecordEventLoss(eventsv1.LossKind_LOSS_KIND_TRANSPORT, math.MaxUint64-1)
	const node, session = "tap-node", "30313233343536373839616263646566"
	r.HandleFailedEvent(routedDNS(node, session, 1))
	r.HandleFailedEvent(routedDNS(node, session, 1))
	require.False(t, r.Losses().CountersSaturated, "same exact event identity is not counted again")
	r.HandleFailedEvent(routedDNS(node, session, 2))
	require.True(t, r.Losses().CountersSaturated)
	require.Equal(t, uint64(math.MaxUint64), r.Losses().Transport)
	require.NoError(t, r.Flush(context.Background()))
	batches := r.routes[eventRouteKey{node, session}].spool.Batches()
	require.Len(t, batches, 1)
	require.EqualValues(t, 2, batches[0].Stats.Losses[0].Count, "diagnostic saturation cannot change exact retained loss coverage")
	require.EqualValues(t, 1, batches[0].Stats.Losses[0].EventSequenceRanges[0].First)
	require.EqualValues(t, 2, batches[0].Stats.Losses[0].EventSequenceRanges[0].Last)
	require.NoError(t, r.Close(context.Background()))
	before := owner.Snapshot()
	m2 := NewManager(config, nil)
	t.Cleanup(m2.Disconnect)
	r2, err := NewEventRouter(m2, routerConfig)
	require.NoError(t, err)
	require.True(t, proto.Equal(before, m2.ForwardingCounters()), "manager/router replacement retains the supplied owner without recounting recovery")
	require.Equal(t, r.Losses(), r2.Losses())
	require.NoError(t, r2.Close(context.Background()))
	config.ForwardingCounters = nil
	m3 := NewManager(config, nil)
	t.Cleanup(m3.Disconnect)
	r3, err := NewEventRouter(m3, routerConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r3.Close(context.Background())) })
	require.NotEqual(t, before.CounterEpoch, m3.ForwardingCounters().CounterEpoch)
	require.Zero(t, m3.ForwardingCounters().TransportEventLossObservations, "recovered custody does not become a new diagnostic loss")
	require.Zero(t, m3.DroppedBatches())
	require.True(t, r3.HasPendingDurableBatches(), "durable state reconstructs independently of new diagnostic epoch")
	m2.ForwardingCounters().CounterEpoch = "changed"
	require.Equal(t, before.CounterEpoch, m2.ForwardingCounters().CounterEpoch)
}

func TestForwardingCountersLiteralFallbackIsUnqualifiedAndSafe(t *testing.T) {
	m := &Manager{}
	m.forwardingCountersOwner().RecordPacketDrops(math.MaxUint64, math.MaxUint64)
	m.recordDropped(forwardingCounterBatch(1), "fixture")
	require.Equal(t, uint64(math.MaxUint64), m.DroppedPackets())
	require.Empty(t, m.ForwardingCounters().CounterEpoch)
	r := &EventRouter{}
	r.recordLoss(eventsv1.LossKind_LOSS_KIND_CAPTURE, math.MaxUint64)
	r.recordLoss(eventsv1.LossKind_LOSS_KIND_CAPTURE, 1)
	require.True(t, r.Losses().CountersSaturated)
	require.Equal(t, uint64(math.MaxUint64), r.Losses().Capture)
	require.Empty(t, r.forwardingCountersOwner().Snapshot().CounterEpoch)
}
