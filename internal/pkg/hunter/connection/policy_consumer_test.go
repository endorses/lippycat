//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type pendingDrainFactory struct {
	provider *mockCaptureManager
	queue    chan *pipeline.PacketBatch
}

func (f *pendingDrainFactory) CreateForwardingManager(ctx context.Context, stream data.DataService_StreamPacketsClient) *forwarding.Manager {
	producer := forwarding.New(forwarding.Config{BatchSize: 1, BatchTimeout: time.Hour, DeferAdmission: true}, &teardownStats{}, f.provider, ctx, f.queue)
	producer.SetStream(stream)
	return producer
}

func TestPendingPacketPolicyHasConsumerBeforeSenderAdmission(t *testing.T) {
	for _, outcome := range []string{"ready", "rejected", "generation_canceled"} {
		t.Run(outcome, func(t *testing.T) {
			peer := &candidateProcessor{packetBatches: make(chan *data.PacketBatch, 4)}
			address := startCandidate(t, peer)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			buffer := capture.NewPacketBuffer(ctx, 4)
			t.Cleanup(buffer.Close)
			provider := &mockCaptureManager{buffer: buffer}
			queue := make(chan *pipeline.PacketBatch, 1)
			queue <- &pipeline.PacketBatch{Sequence: 1, Packets: []*pipeline.PacketEnvelope{{Data: []byte{1}}}}
			drained, release := make(chan struct{}), make(chan struct{})
			var drainOnce sync.Once
			var manager *Manager
			filters := &initializingFilterManager{initialize: func(context.Context, grpc.ClientConnInterface) error { return nil }, pending: func() error {
				_, err := manager.WithForwardingManager(func(routeCtx context.Context, _ *forwarding.Manager) error {
					if err := buffer.Drain(routeCtx); err != nil {
						return err
					}
					drainOnce.Do(func() { close(drained) })
					select {
					case <-release:
						if outcome == "rejected" {
							return errors.New("pending candidate rejected")
						}
						return nil
					case <-routeCtx.Done():
						return routeCtx.Err()
					}
				})
				return err
			}}
			manager = New(failoverTestConfig(address), &mockStatsCollector{}, filters, provider, &pendingDrainFactory{provider, queue}, nil)
			var workers sync.WaitGroup
			manager.Start(ctx, &workers)
			stopped := make(chan struct{})
			go func() { workers.Wait(); close(stopped) }()
			var releaseOnce sync.Once
			unblock := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(func() {
				cancel()
				unblock()
				select {
				case <-stopped:
				case <-time.After(3 * time.Second):
					t.Error("early consumer was not joined")
				}
			})
			select {
			case <-drained:
			case <-time.After(time.Second):
				t.Fatal("pending policy cannot reach its early consumer drain acknowledgement")
			}
			require.Empty(t, peer.packetBatches)
			require.Len(t, queue, 1, "sender must leave retained custody queued before pending policy succeeds")
			if outcome == "generation_canceled" {
				manager.MarkDisconnected()
				cancel()
			} else {
				unblock()
			}
			if outcome == "ready" {
				select {
				case <-peer.packetBatches:
				case <-time.After(time.Second):
					t.Fatal("ready sender did not release queued custody")
				}
			} else {
				cancel()
				select {
				case <-stopped:
				case <-time.After(3 * time.Second):
					t.Fatal("failed pending generation retained consumer ownership")
				}
				require.Empty(t, peer.packetBatches, "failed or canceled pending publication cannot release network admission")
			}
		})
	}
}

type guardedSnapshotFactory struct {
	owner    *Manager
	provider *mockCaptureManager
	guarded  chan bool
}

func (f *guardedSnapshotFactory) CreateForwardingManager(ctx context.Context, stream data.DataService_StreamPacketsClient) *forwarding.Manager {
	unlocked := f.owner.forwardingPolicyMu.TryLock()
	if unlocked {
		f.owner.forwardingPolicyMu.Unlock()
	}
	f.guarded <- !unlocked
	producer := forwarding.New(forwarding.Config{BatchSize: 1, BatchTimeout: time.Hour, DeferAdmission: true}, &teardownStats{}, f.provider, ctx, make(chan *pipeline.PacketBatch, 1))
	producer.SetStream(stream)
	return producer
}

func TestForwardingFactorySnapshotAndNilFallbackSharePolicyGuard(t *testing.T) {
	peer := &candidateProcessor{packetBatches: make(chan *data.PacketBatch, 1)}
	address := startCandidate(t, peer)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	buffer := capture.NewPacketBuffer(ctx, 4)
	t.Cleanup(buffer.Close)
	provider := &mockCaptureManager{buffer: buffer}
	factory := &guardedSnapshotFactory{provider: provider, guarded: make(chan bool, 1)}
	manager := New(failoverTestConfig(address), &mockStatsCollector{}, &mockFilterManager{}, provider, factory, nil)
	factory.owner = manager
	called := false
	found, err := manager.WithForwardingManager(func(_ context.Context, producer *forwarding.Manager) error {
		called = true
		require.Nil(t, producer)
		require.Nil(t, manager.GetForwardingManager(), "no clients lock held during fallback")
		unlocked := manager.forwardingPolicyMu.TryLock()
		if unlocked {
			manager.forwardingPolicyMu.Unlock()
		}
		require.False(t, unlocked, "fallback must retain the same guard used by factory snapshots")
		return nil
	})
	require.NoError(t, err)
	require.False(t, found)
	require.True(t, called)
	var workers sync.WaitGroup
	manager.Start(ctx, &workers)
	t.Cleanup(func() { cancel(); workers.Wait() })
	select {
	case guarded := <-factory.guarded:
		require.True(t, guarded, "configuration snapshot must occur inside the policy generation gate")
	case <-time.After(time.Second):
		t.Fatal("packet forwarding factory did not run")
	}
}

func TestPinnedForwardingPolicyCannotAdoptSuccessorGeneration(t *testing.T) {
	primary, backup := &candidateProcessor{}, &candidateProcessor{}
	primaryAddress, backupAddress := startCandidate(t, primary), startCandidate(t, backup)
	manager, _ := startFailoverManagerWithFilters(t, failoverTestConfig(primaryAddress, backupAddress), nil, &mockFilterManager{})
	awaitActive(t, manager, primaryAddress)
	old := manager.GetForwardingManager()
	entered, release, canceled := make(chan struct{}), make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := manager.WithForwardingManager(func(ctx context.Context, selected *forwarding.Manager) error {
			if selected != old {
				return errors.New("policy selected another route")
			}
			close(entered)
			<-ctx.Done()
			close(canceled)
			<-release
			if selected != old {
				return errors.New("retiring callback adopted successor")
			}
			return nil
		})
		done <- err
	}()
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	<-entered
	primary.reject.Store(true)
	manager.MarkDisconnected()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("retiring policy did not receive generation cancellation")
	}
	select {
	case <-old.ProductionDone():
	case <-time.After(time.Second):
		t.Fatal("early consumer did not join canceled generation")
	}
	require.Same(t, old, manager.GetForwardingManager(), "retirement cannot replace a pinned producer")
	unblock()
	require.NoError(t, <-done)
	awaitActive(t, manager, backupAddress)
	require.NotSame(t, old, manager.GetForwardingManager())
	require.ErrorIs(t, old.WithCaptureBoundary(func() error { t.Fatal("retired owner mutated producer state"); return nil }), forwarding.ErrCaptureProvenance)
}
