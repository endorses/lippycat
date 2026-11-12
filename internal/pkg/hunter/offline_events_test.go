//go:build hunter || all

package hunter

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/stretchr/testify/require"
)

type finiteBlockedEventSink struct {
	entered, release chan struct{}
	once             sync.Once
	finished         atomic.Int32
	closed           atomic.Bool
}

func (s *finiteBlockedEventSink) HandleEvent(context.Context, events.Event) error {
	s.once.Do(func() { close(s.entered) })
	<-s.release
	s.finished.Add(1)
	return nil
}
func (*finiteBlockedEventSink) Flush(context.Context) error   { return nil }
func (s *finiteBlockedEventSink) Close(context.Context) error { s.closed.Store(true); return nil }

func TestFiniteEventCancellationJoinsQueuedDispatcherBeforeSeal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d, err := events.NewDispatcher(events.Config{QueueSize: 4, SinkQueueSize: 4})
	require.NoError(t, err)
	sink := &finiteBlockedEventSink{entered: make(chan struct{}), release: make(chan struct{})}
	require.NoError(t, d.Register(sink))
	require.NoError(t, d.Start(ctx))
	release := sync.OnceFunc(func() { close(sink.release) })
	defer release()
	require.True(t, d.Enqueue(events.NewDNSEvent(events.Envelope{})))
	require.True(t, d.Enqueue(events.NewDNSEvent(events.Envelope{})))
	select {
	case <-sink.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("accepted event did not enter sink")
	}
	h := &Hunter{ctx: ctx, eventDispatcher: d, statsCollector: stats.New()}
	require.NoError(t, h.prepareFiniteEventPass())
	finish := h.finiteEventConsumerFinisher()
	cancel()
	go finish()
	// Rejected admission proves Stop has fenced the producer. The blocked
	// callback must still own the final production boundary after cancellation.
	require.Eventually(t, func() bool { return !d.Enqueue(events.NewDNSEvent(events.Envelope{})) }, 5*time.Second, time.Millisecond)
	require.False(t, sink.closed.Load())
	select {
	case <-h.finiteEventPassDone():
		t.Fatal("production sealed before sink callback joined")
	default:
	}
	release()
	select {
	case <-h.finiteEventPassDone():
	case <-time.After(5 * time.Second):
		t.Fatal("finite dispatcher did not join")
	}
	require.GreaterOrEqual(t, sink.finished.Load(), int32(2))
	require.True(t, sink.closed.Load())
	require.NoError(t, h.eventPass.err)
}
func TestFiniteEventCompletionRejectsUnsettledStorageFaults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status eventspool.Status
		want   error
	}{{"uncertain", eventspool.Status{DurabilityUncertain: true}, eventspool.ErrDurabilityUncertain}, {"checkpoint", eventspool.Status{CheckpointRequired: true}, eventspool.ErrCheckpointRequired}, {"closed", eventspool.Status{Closed: true}, eventspool.ErrClosed}} {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, finiteEventCompletionError(eventspool.CompletionSnapshot{Status: tc.status}), tc.want)
		})
	}
	require.ErrorContains(t, finiteEventCompletionError(eventspool.CompletionSnapshot{Status: eventspool.Status{CleanupError: "cleanup failed"}}), "cleanup failed")
}
