//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func TestFailoverJoinsCancelledGenerationBeforeReplacementAndRejectsLateCallbacks(t *testing.T) {
	for _, mode := range []string{"packets", "events"} {
		t.Run(mode, func(t *testing.T) {
			primary := &candidateProcessor{eventMode: mode == "events"}
			backup := &candidateProcessor{eventMode: mode == "events"}
			primaryAddress, backupAddress := startCandidate(t, primary), startCandidate(t, backup)
			started, cancelled, joined := make(chan struct{}), make(chan struct{}), make(chan struct{})
			release := make(chan struct{})
			releaseOnce := sync.OnceFunc(func() { close(release) })
			var replacementBeforeJoin atomic.Bool
			cfg := failoverTestConfig(primaryAddress, backupAddress)
			cfg.ForwardMode = mode
			cfg.Failover.ReconnectAttempts = 0
			cfg.OpenMediaRules = func(lifetimeCtx, _ context.Context, conn grpc.ClientConnInterface) (func() error, error) {
				if conn.(*grpc.ClientConn).Target() != primaryAddress {
					return nil, nil
				}
				return func() error {
					close(started)
					<-lifetimeCtx.Done()
					close(cancelled)
					<-release
					close(joined)
					return nil
				}, nil
			}
			cfg.OnEndpoint = func(_ context.Context, endpoint failover.Endpoint) error {
				if endpoint.Address == backupAddress {
					select {
					case <-joined:
					default:
						replacementBeforeJoin.Store(true)
						return errors.New("successor started before cancelled predecessor joined")
					}
				}
				return nil
			}
			var events *eventforwarding.Client
			if mode == "events" {
				events = testEventClient(t)
			}
			manager := startFailoverManager(t, cfg, events)
			t.Cleanup(releaseOnce)
			awaitActive(t, manager, primaryAddress)
			select {
			case <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("old generation worker did not start")
			}
			oldGeneration := manager.generation.Load()
			manager.MarkDisconnected()
			select {
			case <-cancelled:
			case <-time.After(3 * time.Second):
				t.Fatal("disconnect did not cancel the old generation")
			}
			require.Equal(t, oldGeneration, manager.generation.Load(), "generation identity must remain owned until old workers join")
			require.Zero(t, backup.registrations.Load(), "a held predecessor still owns its callbacks and clients")
			releaseOnce()
			awaitActive(t, manager, backupAddress)
			require.False(t, replacementBeforeJoin.Load())
			require.EqualValues(t, 1, primary.registrations.Load(), "zero reconnect budget selects the next endpoint directly")
			require.EqualValues(t, 1, backup.registrations.Load())
			require.Equal(t, oldGeneration+1, manager.generation.Load())
			manager.reconnectMu.Lock()
			successorCtx := manager.connCtx
			manager.reconnectMu.Unlock()
			before := manager.Status()
			var callbacks sync.WaitGroup
			for range 64 {
				callbacks.Add(1)
				go func() {
					defer callbacks.Done()
					manager.markGenerationDisconnected(oldGeneration)
				}()
			}
			callbacks.Wait()
			require.NoError(t, successorCtx.Err(), "late old sender/control callbacks cannot cancel the replacement")
			require.Equal(t, before, manager.Status())
			manager.reconnectMu.Lock()
			reconnecting := manager.reconnecting
			manager.reconnectMu.Unlock()
			require.False(t, reconnecting)
		})
	}
}
