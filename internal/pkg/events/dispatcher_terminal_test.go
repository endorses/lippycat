package events

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDispatcherTerminalCallbackPrecedesLoggerAndSeesAdmissionFence(t *testing.T) {
	writer := &blockingLogWriter{entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(writer.release) }) })
	cause := fmt.Errorf("durable publication: %w", terminalDispatcherError{})
	called := make(chan error, 1)
	var d *Dispatcher
	d, err := NewDispatcher(Config{QueueSize: 8, SinkQueueSize: 8, Logger: slog.New(slog.NewTextHandler(writer, nil)), OnTerminalError: func(err error) {
		if !d.terminal.Load() {
			called <- errors.New("callback preceded terminal fence")
			return
		}
		if d.Enqueue(NewDNSEvent(Envelope{})) {
			called <- errors.New("callback admitted post-failure event")
			return
		}
		called <- err
	}})
	require.NoError(t, err)
	require.NoError(t, d.Register(&testSink{handle: func(Event) error { return cause }}))
	require.NoError(t, d.Start(context.Background()))
	require.True(t, d.Enqueue(NewDNSEvent(Envelope{})))
	select {
	case <-writer.entered:
	case <-time.After(time.Second):
		t.Fatal("logger was not reached")
	}
	select {
	case got := <-called:
		require.Same(t, cause, got)
	default:
		t.Fatal("logger ran before terminal callback")
	}
	release.Do(func() { close(writer.release) })
	require.NoError(t, d.Close(context.Background()))
}

type terminalCustodySink struct {
	testSink
	cause   error
	entered chan struct{}
	release chan struct{}
	mu      sync.Mutex
	failed  []Event
}

func (s *terminalCustodySink) HandleEvent(context.Context, Event) error {
	close(s.entered)
	<-s.release
	return s.cause
}
func (s *terminalCustodySink) HandleFailedEvent(event Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failed = append(s.failed, event)
}

func TestDispatcherTerminalCallbackOncePreservesQueuedFailureCustody(t *testing.T) {
	first := fmt.Errorf("first durable failure: %w", terminalDispatcherError{})
	second := fmt.Errorf("second durable failure: %w", terminalDispatcherError{})
	a := &terminalCustodySink{cause: first, entered: make(chan struct{}), release: make(chan struct{})}
	b := &terminalCustodySink{cause: second, entered: make(chan struct{}), release: make(chan struct{})}
	var releaseA, releaseB sync.Once
	t.Cleanup(func() { releaseA.Do(func() { close(a.release) }); releaseB.Do(func() { close(b.release) }) })
	var count atomic.Int32
	notified := make(chan error, 2)
	producer, err := ResumeLiveProducer("node", "30313233343536373839616263646566", 0)
	require.NoError(t, err)
	d, err := NewDispatcher(Config{QueueSize: 8, SinkQueueSize: 8, Producer: producer, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), OnTerminalError: func(err error) { count.Add(1); notified <- err }})
	require.NoError(t, err)
	require.NoError(t, d.Register(a))
	require.NoError(t, d.Register(b))
	require.NoError(t, d.Start(context.Background()))
	for i := 0; i < 3; i++ {
		require.True(t, d.Enqueue(NewDNSEvent(Envelope{})))
	}
	select {
	case <-a.entered:
	case <-time.After(time.Second):
		t.Fatal("first sink did not start")
	}
	select {
	case <-b.entered:
	case <-time.After(time.Second):
		t.Fatal("second sink did not start")
	}
	require.Eventually(t, func() bool { return d.Stats().Dispatched == 6 }, time.Second, time.Millisecond)
	releaseA.Do(func() { close(a.release) })
	select {
	case cause := <-notified:
		require.Same(t, first, cause)
	case <-time.After(time.Second):
		t.Fatal("terminal callback missing")
	}
	require.False(t, d.Enqueue(NewDNSEvent(Envelope{})))
	releaseB.Do(func() { close(b.release) })
	require.NoError(t, d.Close(context.Background()))
	require.Equal(t, int32(1), count.Load())
	require.Equal(t, uint64(2), d.Stats().SinkErrors)
	for _, sink := range []*terminalCustodySink{a, b} {
		sink.mu.Lock()
		failed := append([]Event(nil), sink.failed...)
		sink.mu.Unlock()
		require.Len(t, failed, 2)
		require.Equal(t, uint64(2), failed[0].Envelope().EventSequence)
		require.Equal(t, uint64(3), failed[1].Envelope().EventSequence)
		require.True(t, HasValidDeliveryIdentity(failed[0].Envelope()))
	}
}

func TestDispatcherOrdinaryErrorsAndQueueDropsDoNotNotifyTerminal(t *testing.T) {
	var count atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	var first, unblock sync.Once
	t.Cleanup(func() { unblock.Do(func() { close(release) }) })
	d, err := NewDispatcher(Config{QueueSize: 1, SinkQueueSize: 1, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), OnTerminalError: func(error) { count.Add(1) }})
	require.NoError(t, err)
	require.False(t, d.Enqueue(NewDNSEvent(Envelope{})), "not-started drop is not terminal")
	require.NoError(t, d.Register(&testSink{handle: func(Event) error {
		first.Do(func() { close(entered) })
		<-release
		return errors.New("ordinary sink failure")
	}}))
	require.NoError(t, d.Start(context.Background()))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	require.True(t, d.EnqueueLossless(ctx, NewDNSEvent(Envelope{})))
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("sink did not start")
	}
	require.True(t, d.EnqueueLossless(ctx, NewDNSEvent(Envelope{})))
	require.Eventually(t, func() bool { return d.Stats().Dispatched == 2 }, time.Second, time.Millisecond)
	// The third lossless event waits on the full sink queue. The fourth then
	// occupies the dispatcher queue, so ordinary nonblocking admission must drop.
	require.True(t, d.EnqueueLossless(ctx, NewDNSEvent(Envelope{})))
	require.Eventually(t, func() bool { return len(d.queue) == 0 }, time.Second, time.Millisecond)
	require.True(t, d.EnqueueLossless(ctx, NewDNSEvent(Envelope{})))
	require.False(t, d.Enqueue(NewDNSEvent(Envelope{})), "full queue is not terminal")
	unblock.Do(func() { close(release) })
	require.NoError(t, d.Close(context.Background()))
	require.Equal(t, uint64(4), d.Stats().SinkErrors)
	require.Zero(t, count.Load())
	require.False(t, d.terminal.Load())
}
