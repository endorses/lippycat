//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

type joinedFlushEventSink struct {
	finiteBlockedEventSink
	flushErr error
	flushes  atomic.Int32
}

func (s *joinedFlushEventSink) Flush(context.Context) error { s.flushes.Add(1); return s.flushErr }

func TestJoinedEventCancellationRequiresSuccessfulFlush(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "settled", true: "flush_failed"}[failed], func(t *testing.T) {
			failure := errors.New("accepted event flush failed")
			sink := &joinedFlushEventSink{finiteBlockedEventSink: finiteBlockedEventSink{entered: make(chan struct{}), release: make(chan struct{})}}
			if failed {
				sink.flushErr = failure
			}
			dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 2})
			require.NoError(t, err)
			require.NoError(t, dispatcher.Register(sink))
			require.NoError(t, dispatcher.Start(context.Background()))
			require.True(t, dispatcher.Enqueue(events.NewDNSEvent(events.Envelope{})))
			<-sink.entered
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			done := make(chan error, 1)
			go func() { done <- closeJoinedEventDispatcher(ctx, dispatcher) }()
			require.Eventually(t, func() bool { return !dispatcher.Enqueue(events.NewDNSEvent(events.Envelope{})) }, time.Second, time.Millisecond)
			require.False(t, sink.closed.Load())
			close(sink.release)
			err = <-done
			if failed {
				require.ErrorIs(t, err, failure)
			} else {
				require.NoError(t, err)
			}
			require.Positive(t, sink.flushes.Load(), "a canceled wait cannot skip accepted-event flush")
			require.True(t, sink.closed.Load())
		})
	}
}

func TestJoinedEventDeadlinePreservesFlushFailure(t *testing.T) {
	sink := &joinedFlushEventSink{flushErr: context.DeadlineExceeded}
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 2})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Register(sink))
	require.NoError(t, dispatcher.Start(context.Background()))
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	require.ErrorIs(t, closeJoinedEventDispatcher(ctx, dispatcher), context.DeadlineExceeded)
	require.True(t, sink.closed.Load())
}
