package events

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDispatcherProducerExhaustionNotifiesEveryAssignmentEntryPoint(t *testing.T) {
	for _, entry := range []string{"identity", "enqueue", "batch", "lossless"} {
		t.Run(entry, func(t *testing.T) {
			producer, err := ResumeLiveProducer("node", "30313233343536373839616263646566", ^uint64(0)-1)
			require.NoError(t, err)
			require.NoError(t, producer.AssignmentError())
			var calls atomic.Int32
			var callbackUnlocked atomic.Bool
			var cause error
			var d *Dispatcher
			d, err = NewDispatcher(Config{QueueSize: 8, SinkQueueSize: 8, Producer: producer, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), OnTerminalError: func(err error) {
				calls.Add(1)
				cause = err
				require.True(t, d.terminal.Load())
				unlocked := d.admissionMu.TryLock()
				callbackUnlocked.Store(unlocked)
				if unlocked {
					d.admissionMu.Unlock()
				}
			}})
			require.NoError(t, err)
			sink := &testSink{}
			require.NoError(t, d.Register(sink))
			require.NoError(t, d.Start(context.Background()))
			invoke := func() bool {
				event := NewDNSEvent(Envelope{})
				switch entry {
				case "identity":
					assigned := d.AssignIdentity(event)
					return !isNilEvent(assigned) && HasValidDeliveryIdentity(assigned.Envelope())
				case "enqueue":
					return d.Enqueue(event)
				case "batch":
					return d.EnqueueBatch([]Event{event})
				case "lossless":
					return d.EnqueueLossless(context.Background(), event)
				default:
					panic("unknown fixture")
				}
			}
			if entry == "identity" {
				last := d.AssignIdentity(NewDNSEvent(Envelope{}))
				require.Equal(t, ^uint64(0), last.Envelope().EventSequence)
				require.True(t, d.Enqueue(last))
			} else {
				require.True(t, invoke())
			}
			require.ErrorIs(t, producer.AssignmentError(), ErrProducerSequenceExhausted)
			require.Zero(t, calls.Load(), "final valid identity must admit without terminal notification")
			require.False(t, d.terminal.Load())
			require.False(t, invoke())
			require.Same(t, ErrProducerSequenceExhausted, cause)
			require.True(t, callbackUnlocked.Load(), "callback must run outside assignment lock")
			require.Equal(t, int32(1), calls.Load())
			require.False(t, invoke())
			require.Equal(t, int32(1), calls.Load())
			require.NoError(t, d.Close(context.Background()))
			sink.mu.Lock()
			accepted := append([]Event(nil), sink.events...)
			sink.mu.Unlock()
			require.Len(t, accepted, 1, "accepted final event must survive the later admission fence")
			require.Equal(t, ^uint64(0), accepted[0].Envelope().EventSequence)
			require.True(t, HasValidDeliveryIdentity(accepted[0].Envelope()))
		})
	}
}

type unsupportedIdentityEvent struct{ Event }

func TestDispatcherExhaustedProducerDoesNotFaultOnUnsupportedOrNilInput(t *testing.T) {
	producer, err := ResumeLiveProducer("node", "30313233343536373839616263646566", ^uint64(0)-1)
	require.NoError(t, err)
	final := producer.Assign(NewDNSEvent(Envelope{}))
	require.True(t, HasValidDeliveryIdentity(final.Envelope()))
	var calls atomic.Int32
	d, err := NewDispatcher(Config{QueueSize: 8, Producer: producer, OnTerminalError: func(error) { calls.Add(1) }})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	for _, event := range []Event{nil, (*DNSEvent)(nil), unsupportedIdentityEvent{NewDNSEvent(Envelope{})}} {
		_ = d.AssignIdentity(event)
		require.False(t, d.Enqueue(event))
		require.False(t, d.EnqueueBatch([]Event{event}))
		require.False(t, d.EnqueueLossless(context.Background(), event))
	}
	require.Zero(t, calls.Load())
	require.False(t, d.terminal.Load())
	require.NoError(t, d.Close(context.Background()))
}

func TestLosslessAdmissionRespectsTerminalSinkFence(t *testing.T) {
	producer, err := ResumeLiveProducer("node", "30313233343536373839616263646566", 0)
	require.NoError(t, err)
	sink := &terminalCustodySink{cause: terminalDispatcherError{}, entered: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(sink.release) }) })
	d, err := NewDispatcher(Config{QueueSize: 8, Producer: producer, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	require.NoError(t, err)
	require.NoError(t, d.Register(sink))
	require.NoError(t, d.Start(context.Background()))
	require.True(t, d.EnqueueLossless(context.Background(), NewDNSEvent(Envelope{})))
	select {
	case <-sink.entered:
	case <-time.After(time.Second):
		t.Fatal("terminal sink did not start")
	}
	require.True(t, d.EnqueueLossless(context.Background(), NewDNSEvent(Envelope{})))
	release.Do(func() { close(sink.release) })
	require.Eventually(t, d.terminal.Load, time.Second, time.Millisecond)
	require.False(t, d.EnqueueLossless(context.Background(), NewDNSEvent(Envelope{})))
	require.NoError(t, d.Close(context.Background()))
	sink.mu.Lock()
	failed := append([]Event(nil), sink.failed...)
	sink.mu.Unlock()
	require.Len(t, failed, 1, "already accepted lossless event must drain to failure custody")
	require.Equal(t, uint64(2), failed[0].Envelope().EventSequence)
	require.True(t, HasValidDeliveryIdentity(failed[0].Envelope()))
}
