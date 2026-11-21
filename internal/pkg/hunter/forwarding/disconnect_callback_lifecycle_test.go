//go:build hunter || all

package forwarding

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func awaitDisconnectCallbackSignal(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(5 * time.Second):
		t.Fatal("disconnect callback lifecycle did not reach barrier")
	}
}

func TestDisconnectCallbackRetirementJoinsAcceptedNotification(t *testing.T) {
	for _, pending := range []bool{false, true} {
		for _, operation := range []string{"wait", "close"} {
			t.Run(map[bool]string{false: "signal", true: "pending_install"}[pending]+"/"+operation, func(t *testing.T) {
				m := New(Config{BatchSink: func(*pipeline.PacketBatch) error { return nil }}, &flowStats{}, nil, t.Context(), nil)
				entered, release, callbackDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
				unblock := sync.OnceFunc(func() { close(release) })
				t.Cleanup(unblock)
				var calls atomic.Uint64
				callback := func() {
					defer close(callbackDone)
					calls.Add(1)
					close(entered)
					<-release
					// Retirement must not join while retaining any of these
					// callback-accessible locks. Setter reentry must also work.
					m.SetDisconnectCallback(nil)
					m.processingMu.Lock()
					m.processingMu.Unlock()
					m.sealMu.Lock()
					m.sealMu.Unlock()
				}
				if pending {
					m.signalDisconnect()
				}
				m.SetDisconnectCallback(callback)
				if !pending {
					m.signalDisconnect()
				}
				awaitDisconnectCallbackSignal(t, entered)
				retired := make(chan error, 1)
				go func() {
					if operation == "close" {
						retired <- m.Close()
					} else {
						m.Wait()
						retired <- nil
					}
				}()
				// Observe the real launch fence before checking the negative
				// completion condition, rather than sleeping for scheduling.
				require.Eventually(t, func() bool {
					m.disconnectMu.Lock()
					defer m.disconnectMu.Unlock()
					return m.disconnectRetired
				}, 5*time.Second, time.Millisecond)
				select {
				case <-retired:
					t.Fatal("retirement returned while its callback was still live")
				default:
				}
				m.SetDisconnectCallback(func() { calls.Add(1) })
				m.signalDisconnect()
				unblock()
				awaitDisconnectCallbackSignal(t, callbackDone)
				select {
				case err := <-retired:
					require.NoError(t, err)
				case <-time.After(5 * time.Second):
					t.Fatal("retirement did not join the released callback")
				}
				m.Wait()
				require.NoError(t, m.Close())
				require.EqualValues(t, 1, calls.Load())
			})
		}
	}
}

func TestDisconnectCallbackLateInstallCannotReopenRetiredOwner(t *testing.T) {
	for _, pending := range []bool{false, true} {
		for _, operation := range []string{"wait", "close"} {
			t.Run(map[bool]string{false: "late_signal", true: "pending_signal"}[pending]+"/"+operation, func(t *testing.T) {
				m := New(Config{BatchSink: func(*pipeline.PacketBatch) error { return nil }}, &flowStats{}, nil, t.Context(), nil)
				if pending {
					m.signalDisconnect()
				}
				if operation == "close" {
					require.NoError(t, m.Close())
				} else {
					m.Wait()
				}
				var calls atomic.Uint64
				m.SetDisconnectCallback(func() { calls.Add(1) })
				m.signalDisconnect()
				m.Wait()
				require.NoError(t, m.Close())
				require.Zero(t, calls.Load())
				m.disconnectMu.Lock()
				require.True(t, m.disconnectRetired)
				require.Nil(t, m.disconnectCallback)
				m.disconnectMu.Unlock()
			})
		}
	}
}

func TestDisconnectCallbackPendingNotificationIsExactlyOnce(t *testing.T) {
	m := New(Config{BatchSink: func(*pipeline.PacketBatch) error { return nil }}, &flowStats{}, nil, t.Context(), nil)
	m.signalDisconnect()
	var calls atomic.Uint64
	var setters sync.WaitGroup
	for range 16 {
		setters.Go(func() {
			m.SetDisconnectCallback(func() { calls.Add(1) })
			m.signalDisconnect()
		})
	}
	setters.Wait()
	m.Wait()
	require.EqualValues(t, 1, calls.Load())
	require.NoError(t, m.Close())
}

func TestDisconnectCallbackActiveCloseDoesNotSuppressSenderCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	stream := &blockingStream{ctx: ctx, started: make(chan struct{})}
	queue := make(chan *pipeline.PacketBatch, 1)
	m := New(Config{BatchSize: 1, SendTimeout: time.Hour}, &flowStats{}, nil, ctx, queue)
	t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
	m.SetStream(stream)
	var calls atomic.Uint64
	m.SetDisconnectCallback(func() { calls.Add(1); cancel() })
	queue <- &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{{}}}
	awaitDisconnectCallbackSignal(t, stream.started)
	// Close historically requires an already joined sender. Preserve that
	// compatibility behavior without treating this early call as full retirement
	// or fencing the callback still needed by its blocked sender.
	require.NoError(t, m.Close())
	m.disconnectMu.Lock()
	require.False(t, m.disconnectRetired)
	m.disconnectMu.Unlock()
	m.signalDisconnect()
	joined := make(chan struct{})
	go func() { m.Wait(); close(joined) }()
	awaitDisconnectCallbackSignal(t, joined)
	require.EqualValues(t, 1, calls.Load())
	require.True(t, m.senderStopped.Load())
	require.EqualValues(t, 1, stream.closed.Load())
	require.NoError(t, m.Close())
}
