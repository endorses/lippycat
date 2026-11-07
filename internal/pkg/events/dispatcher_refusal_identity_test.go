package events

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type refusalObserver struct {
	testSink
	dropMu sync.Mutex
	drops  []Envelope
}

func (s *refusalObserver) LockDropBoundary()   { s.dropMu.Lock() }
func (s *refusalObserver) UnlockDropBoundary() { s.dropMu.Unlock() }
func (s *refusalObserver) HandleDroppedEventLocked(event Event, _ time.Time) {
	s.drops = append(s.drops, event.Envelope())
}

func TestBatchPartialIdentityAllocationReportsOnlyInaccessibleLocalPrefix(t *testing.T) {
	producer, err := ResumeLiveProducer("node", "30313233343536373839616263646566", ^uint64(0)-1)
	require.NoError(t, err)
	var d *Dispatcher
	unlocked := false
	d, err = NewDispatcher(Config{QueueSize: 8, Producer: producer, OnTerminalError: func(error) {
		unlocked = d.admissionMu.TryLock()
		if unlocked {
			d.admissionMu.Unlock()
		}
	}})
	require.NoError(t, err)
	observer := &refusalObserver{}
	require.NoError(t, d.Register(observer))
	require.NoError(t, d.Start(t.Context()))
	t.Cleanup(func() { require.NoError(t, d.Close(context.Background())) })
	input := []Event{NewDNSEvent(Envelope{}), NewDNSEvent(Envelope{})}
	require.False(t, d.EnqueueBatch(input))
	require.True(t, unlocked, "terminal notification must not run under the identity admission lock")
	require.Zero(t, input[0].Envelope().EventSequence, "the caller cannot recover the locally minted prefix identity from its immutable input")
	require.Len(t, observer.drops, 1)
	require.Equal(t, ^uint64(0), observer.drops[0].EventSequence)
	require.EqualValues(t, 1, d.Stats().AssignedRefusals)
	require.EqualValues(t, 1, d.Stats().UnassignedRefusals)
	require.Zero(t, d.Stats().Enqueued)
}

func TestRejectedIdentifiedBatchRetainsCallerCustodyWithoutLossProof(t *testing.T) {
	producer, err := NewLiveProducer("node")
	require.NoError(t, err)
	input := []Event{producer.Assign(NewDNSEvent(Envelope{})), producer.Assign(NewDNSEvent(Envelope{}))}
	for _, capacity := range []int{1, 2} {
		d, err := NewDispatcher(Config{QueueSize: capacity, SinkQueueSize: 8})
		require.NoError(t, err)
		observer := &refusalObserver{}
		require.NoError(t, d.Register(observer))
		require.NoError(t, d.Start(t.Context()))
		require.Equal(t, capacity == 2, d.EnqueueBatch(input))
		require.NoError(t, d.Close(context.Background()))
		require.Empty(t, observer.drops, "a refused ACK-boundary batch can be retried unchanged by its existing owner")
		require.Zero(t, d.Stats().Dropped)
		if capacity == 2 {
			require.Len(t, observer.events, 2)
			require.Equal(t, input[0].Envelope(), observer.events[0].Envelope())
			require.Equal(t, input[1].Envelope(), observer.events[1].Envelope())
		}
	}
}

type refusalCancellingAssigner struct {
	producer *Producer
	cancel   context.CancelFunc
}

func (a *refusalCancellingAssigner) Assign(event Event) Event {
	assigned := a.producer.Assign(event)
	if a.cancel != nil {
		a.cancel()
	}
	return assigned
}

func TestLosslessCancelledAdmissionRetainsCallerIdentityAndReportsNewIdentity(t *testing.T) {
	for _, preidentified := range []bool{false, true} {
		producer, err := NewLiveProducer("node")
		require.NoError(t, err)
		input := Event(NewDNSEvent(Envelope{}))
		if preidentified {
			input = producer.Assign(input)
		}
		ctx, cancel := context.WithCancel(t.Context())
		assigner := &refusalCancellingAssigner{producer: producer, cancel: cancel}
		d, err := NewDispatcher(Config{QueueSize: 1, Producer: assigner})
		require.NoError(t, err)
		observer := &refusalObserver{}
		require.NoError(t, d.Register(observer))
		// Isolate the admission boundary with no drain worker: the queue stays
		// full until cancellation after assignment deterministically wins.
		d.started, d.ctx = true, t.Context()
		d.queue <- dispatchItem{event: NewDNSEvent(Envelope{})}
		require.False(t, d.EnqueueLossless(ctx, input))
		require.EqualValues(t, 1, d.Stats().AssignedRefusals)
		if preidentified {
			require.Empty(t, observer.drops)
			<-d.queue
			assigner.cancel = nil
			require.True(t, d.EnqueueLossless(t.Context(), input))
			require.Equal(t, input.Envelope(), (<-d.queue).event.Envelope(), "retry keeps its original caller-owned identity")
		} else {
			require.Len(t, observer.drops, 1)
			require.EqualValues(t, 1, observer.drops[0].EventSequence)
			require.Zero(t, input.Envelope().EventSequence)
		}
		cancel()
	}
}

func TestUnassignedRefusalObservationsSaturateWithoutInventingIdentity(t *testing.T) {
	d, err := NewDispatcher(Config{QueueSize: 1})
	require.NoError(t, err)
	d.unassignedDropped.Store(^uint64(0))
	require.False(t, d.Enqueue(NewDNSEvent(Envelope{})))
	require.Equal(t, ^uint64(0), d.Stats().UnassignedRefusals)
	require.Zero(t, d.Stats().AssignedRefusals)
	require.True(t, d.Stats().RefusalCountersSaturated)
}
