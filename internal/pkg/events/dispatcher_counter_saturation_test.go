package events

import (
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// As in the existing full-admission-queue fixture, isolate queue admission
// without a drain worker. No goroutine or sink is started by this helper.
func counterAdmissionDispatcher(t *testing.T, capacity int) *Dispatcher {
	t.Helper()
	d := newTestDispatcher(t, capacity, capacity)
	d.mu.Lock()
	d.started, d.ctx = true, t.Context()
	d.mu.Unlock()
	return d
}

func closeCounterDispatcher(t *testing.T, d *Dispatcher) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, d.Close(ctx))
}

func TestDispatcherCounterSaturationActualAdmission(t *testing.T) {
	for _, mode := range []string{"single", "atomic batch", "lossless"} {
		t.Run(mode, func(t *testing.T) {
			d := counterAdmissionDispatcher(t, 4)
			increment := uint64(1)
			if mode == "atomic batch" {
				increment = 2
			}
			d.enqueued.Store(math.MaxUint64 - increment)
			enqueue := func() bool {
				event := NewDNSEvent(Envelope{})
				switch mode {
				case "atomic batch":
					return d.EnqueueBatch([]Event{event, NewHTTPEvent(Envelope{})})
				case "lossless":
					return d.EnqueueLossless(t.Context(), event)
				default:
					return d.Enqueue(event)
				}
			}
			require.True(t, enqueue())
			exact := d.Stats()
			require.Equal(t, uint64(math.MaxUint64), exact.Enqueued)
			require.False(t, exact.CountersSaturated, "an exactly representable maximum is still exact")
			if mode == "atomic batch" {
				require.False(t, d.EnqueueBatch([]Event{NewDNSEvent(Envelope{}), NewDNSEvent(Envelope{}), NewDNSEvent(Envelope{})}))
				require.Equal(t, 2, d.QueueDepth(), "refused atomic batch admits no prefix")
				require.Equal(t, exact, d.Stats(), "caller-owned batch refusal creates no dispatcher loss or counter overflow")
			}
			require.True(t, enqueue())
			stats := d.Stats()
			require.Equal(t, uint64(math.MaxUint64), stats.Enqueued)
			require.True(t, stats.CountersSaturated)
			require.False(t, stats.RefusalCountersSaturated)
			require.Equal(t, exact.CounterEpoch, stats.CounterEpoch)
			require.Equal(t, int(2*increment), d.QueueDepth(), "counter saturation never refuses real queue capacity")
			require.Equal(t, stats, d.Stats(), "snapshot reads neither clear overflow nor consume admitted work")
		})
	}
}

func TestDispatcherCounterSaturationActualFullQueue(t *testing.T) {
	d := counterAdmissionDispatcher(t, 1)
	require.True(t, d.Enqueue(NewDNSEvent(Envelope{})))
	d.dropped.Store(math.MaxUint64 - 1)
	require.False(t, d.Enqueue(NewDNSEvent(Envelope{})))
	require.Equal(t, uint64(math.MaxUint64), d.Stats().Dropped)
	require.False(t, d.Stats().CountersSaturated)
	require.False(t, d.Enqueue(NewDNSEvent(Envelope{})))
	stats := d.Stats()
	require.Equal(t, uint64(math.MaxUint64), stats.Dropped)
	require.True(t, stats.CountersSaturated)
	require.False(t, stats.RefusalCountersSaturated, "ordinary drop overflow must not claim identity-refusal overflow")
	require.EqualValues(t, 2, stats.UnassignedRefusals)
	require.Zero(t, stats.AssignedRefusals)
	require.Equal(t, 1, d.QueueDepth())
}

func TestDispatcherCounterSaturationActualRefusalKeepsExactProofs(t *testing.T) {
	for _, assigned := range []bool{false, true} {
		name := "unassigned"
		if assigned {
			name = "assigned"
		}
		t.Run(name, func(t *testing.T) {
			d := newTestDispatcher(t, 1, 1)
			observer := &refusalObserver{}
			require.NoError(t, d.Register(observer))
			event := Event(NewDNSEvent(Envelope{}))
			counter := &d.unassignedDropped
			if assigned {
				producer, err := NewLiveProducer("counter-test")
				require.NoError(t, err)
				event = producer.Assign(event)
				counter = &d.assignedDropped
			}
			counter.Store(math.MaxUint64 - 1)
			require.False(t, d.Enqueue(event), "pre-start refusal uses the real identity accounting boundary")
			require.Equal(t, uint64(math.MaxUint64), counter.Load())
			require.False(t, d.Stats().RefusalCountersSaturated)
			require.False(t, d.Stats().CountersSaturated)
			require.False(t, d.Enqueue(event))
			stats := d.Stats()
			require.Equal(t, uint64(math.MaxUint64), counter.Load())
			require.True(t, stats.RefusalCountersSaturated)
			require.True(t, stats.CountersSaturated)
			require.EqualValues(t, 2, stats.Dropped)
			if assigned {
				require.Equal(t, []Envelope{event.Envelope(), event.Envelope()}, observer.drops, "saturation must not suppress exact identity notifications")
				require.Zero(t, stats.UnassignedRefusals)
			} else {
				require.Empty(t, observer.drops, "unassigned refusal cannot invent exact coverage")
				require.Zero(t, stats.AssignedRefusals)
			}
		})
	}
}

func TestDispatcherCounterSaturationActualFanout(t *testing.T) {
	for _, lossless := range []bool{false, true} {
		name := "best effort"
		if lossless {
			name = "lossless"
		}
		t.Run(name, func(t *testing.T) {
			d := newTestDispatcher(t, 8, 8)
			first, second := &testSink{}, &testSink{}
			require.NoError(t, d.Register(first))
			require.NoError(t, d.Register(second))
			d.dispatched.Store(math.MaxUint64 - 2)
			require.NoError(t, d.Start(t.Context()))
			t.Cleanup(func() { closeCounterDispatcher(t, d) })
			for i := 0; i < 2; i++ {
				event := NewDNSEvent(Envelope{})
				if lossless {
					require.True(t, d.EnqueueLossless(t.Context(), event))
				} else {
					require.True(t, d.Enqueue(event))
				}
				require.NoError(t, d.Flush(t.Context()))
				stats := d.Stats()
				require.Equal(t, uint64(math.MaxUint64), stats.Dispatched)
				require.Equal(t, i != 0, stats.CountersSaturated)
				require.False(t, stats.RefusalCountersSaturated)
			}
			first.mu.Lock()
			require.Len(t, first.events, 2)
			first.mu.Unlock()
			second.mu.Lock()
			require.Len(t, second.events, 2)
			second.mu.Unlock()
			require.EqualValues(t, 2, d.Stats().Enqueued, "dispatched counts fanout, enqueued counts producer events")
		})
	}
}

func TestDispatcherCounterSaturationActualSinkQueueRefusal(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	enter := sync.OnceFunc(func() { close(entered) })
	unblock := sync.OnceFunc(func() { close(release) })
	observer := &droppedEventTestSink{}
	observer.handle = func(Event) error { enter(); <-release; return nil }
	d := newTestDispatcher(t, 4, 1)
	require.NoError(t, d.Register(observer))
	require.NoError(t, d.Start(t.Context()))
	t.Cleanup(func() { unblock(); closeCounterDispatcher(t, d) })
	require.True(t, d.Enqueue(NewDNSEvent(Envelope{})))
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first sink delivery did not enter its barrier")
	}
	require.True(t, d.Enqueue(NewDNSEvent(Envelope{})))
	require.Eventually(t, func() bool { return d.Stats().Dispatched == 2 }, time.Second, time.Millisecond)
	d.sinkDropped.Store(math.MaxUint64 - 1)
	for i := uint64(1); i <= 2; i++ {
		require.True(t, d.Enqueue(NewDNSEvent(Envelope{})))
		require.Eventually(t, func() bool { return observer.dropped.Load() == i }, time.Second, time.Millisecond)
		stats := d.Stats()
		require.Equal(t, uint64(math.MaxUint64), stats.SinkDropped)
		require.Equal(t, i == 2, stats.CountersSaturated)
		require.False(t, stats.RefusalCountersSaturated)
		require.Equal(t, i, stats.UnassignedRefusals)
	}
	unblock()
	require.NoError(t, d.Flush(t.Context()))
	require.EqualValues(t, 4, d.Stats().Enqueued)
	require.EqualValues(t, 2, d.Stats().Dispatched)
}

func TestDispatcherCounterSaturationConcurrentSinkErrors(t *testing.T) {
	const workers = 8
	for _, overflow := range []bool{false, true} {
		name := "exact maximum"
		if overflow {
			name = "overflow"
		}
		t.Run(name, func(t *testing.T) {
			d := newTestDispatcher(t, 2, 2)
			entered, release := make(chan struct{}, workers), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			var calls atomic.Uint64
			for range workers {
				require.NoError(t, d.Register(&testSink{handle: func(Event) error {
					entered <- struct{}{}
					<-release
					calls.Add(1)
					return errors.New("test sink failure")
				}}))
			}
			room := uint64(workers)
			if overflow {
				room /= 2
			}
			d.sinkErrors.Store(math.MaxUint64 - room)
			require.NoError(t, d.Start(t.Context()))
			t.Cleanup(func() { unblock(); closeCounterDispatcher(t, d) })
			require.True(t, d.Enqueue(NewDNSEvent(Envelope{})))
			for range workers {
				select {
				case <-entered:
				case <-time.After(5 * time.Second):
					t.Fatal("sink worker did not enter its concurrent error barrier")
				}
			}
			unblock()
			require.NoError(t, d.Flush(t.Context()))
			stats := d.Stats()
			require.EqualValues(t, workers, calls.Load())
			require.Equal(t, uint64(math.MaxUint64), stats.SinkErrors)
			require.Equal(t, overflow, stats.CountersSaturated)
			require.False(t, stats.RefusalCountersSaturated)
			require.EqualValues(t, workers, stats.Dispatched)
			require.Zero(t, stats.SinkDropped)
			require.Zero(t, stats.Dropped)
			require.Equal(t, stats, d.Stats(), "counter snapshots stay observational after concurrent updates")
		})
	}
}
