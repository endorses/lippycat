//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type checkedRouteFactory struct {
	checked, legacy atomic.Int32
	create          func(context.Context, data.DataService_StreamPacketsClient) (*forwarding.Manager, error)
	contexts        chan context.Context
}

func (f *checkedRouteFactory) CreateForwardingManagerChecked(ctx context.Context, stream data.DataService_StreamPacketsClient) (*forwarding.Manager, error) {
	f.checked.Add(1)
	if f.contexts != nil {
		f.contexts <- ctx
	}
	return f.create(ctx, stream)
}
func (f *checkedRouteFactory) CreateForwardingManager(ctx context.Context, stream data.DataService_StreamPacketsClient) *forwarding.Manager {
	f.legacy.Add(1)
	if f.contexts != nil {
		f.contexts <- ctx
	}
	owner, _ := f.create(ctx, stream)
	return owner
}

// Hiding the optional checked method exercises existing factory compatibility.
type legacyRouteFactory struct{ inner *checkedRouteFactory }

func (f legacyRouteFactory) CreateForwardingManager(ctx context.Context, stream data.DataService_StreamPacketsClient) *forwarding.Manager {
	return f.inner.CreateForwardingManager(ctx, stream)
}

func startCheckedFactoryManager(t *testing.T, factory ForwardingManagerFactory, pending *atomic.Int32) (*Manager, <-chan struct{}, *candidateProcessor) {
	t.Helper()
	peer := &candidateProcessor{packetBatches: make(chan *data.PacketBatch, 1)}
	config := failoverTestConfig(startCandidate(t, peer))
	config.MaxReconnectAttempts = 1
	filters := &initializingFilterManager{initialize: func(context.Context, grpc.ClientConnInterface) error { return nil }, pending: func() error { pending.Add(1); return nil }}
	manager := New(config, &mockStatsCollector{}, filters, nil, factory, nil)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	manager.Start(ctx, &wg)
	stopped := make(chan struct{})
	go func() { wg.Wait(); close(stopped) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(3 * time.Second):
			t.Error("checked factory connection generation did not stop")
		}
	})
	return manager, stopped, peer
}

func TestCheckedFactoryFailureNeverPublishesOrAppliesPendingPolicy(t *testing.T) {
	for _, scenario := range []string{"error", "nil", "legacy initialization", "owner and error"} {
		t.Run(scenario, func(t *testing.T) {
			want := errors.New("factory construction refused")
			factory := &checkedRouteFactory{contexts: make(chan context.Context, 1)}
			factory.create = func(ctx context.Context, stream data.DataService_StreamPacketsClient) (*forwarding.Manager, error) {
				switch scenario {
				case "error":
					return nil, want
				case "nil":
					return nil, nil
				case "legacy initialization":
					return forwarding.New(forwarding.Config{BatchSize: -1}, &teardownStats{}, nil, ctx, nil), nil
				default:
					owner := forwarding.New(forwarding.Config{BatchSize: 1, ExternalProducer: true, DeferAdmission: true}, &teardownStats{}, nil, ctx, make(chan *pipeline.PacketBatch, 1))
					owner.SetStream(stream)
					return owner, want
				}
			}
			var selected ForwardingManagerFactory = factory
			if scenario == "legacy initialization" {
				selected = legacyRouteFactory{factory}
			}
			var pending atomic.Int32
			manager, stopped, peer := startCheckedFactoryManager(t, selected, &pending)
			select {
			case <-stopped:
			case <-time.After(3 * time.Second):
				t.Fatal("failed construction did not terminate exhausted connection attempt")
			}
			require.Nil(t, manager.GetForwardingManager())
			require.Zero(t, pending.Load(), "construction failure cannot publish pending capture policy")
			require.Empty(t, manager.modeReady, "construction failure cannot announce ready ingress")
			require.Empty(t, peer.packetBatches)
			require.Equal(t, "terminal", manager.Status().State)
			if scenario == "error" || scenario == "owner and error" {
				require.Contains(t, manager.Status().Reason, want.Error())
			}
			select {
			case ctx := <-factory.contexts:
				require.ErrorIs(t, ctx.Err(), context.Canceled)
			default:
				t.Fatal("factory was not invoked")
			}
			if scenario == "legacy initialization" {
				require.EqualValues(t, 1, factory.legacy.Load())
				require.Zero(t, factory.checked.Load())
			} else {
				require.EqualValues(t, 1, factory.checked.Load())
				require.Zero(t, factory.legacy.Load(), "checked errors must never fall back to a legacy owner")
			}
		})
	}
}

func TestCheckedAndLegacyFactoriesPreserveSuccessfulAdmission(t *testing.T) {
	for _, checked := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "checked"}[checked], func(t *testing.T) {
			queue := make(chan *pipeline.PacketBatch, 1)
			queue <- &pipeline.PacketBatch{Sequence: 1, Packets: []*pipeline.PacketEnvelope{{Data: []byte{1}}}}
			factory := &checkedRouteFactory{create: func(ctx context.Context, stream data.DataService_StreamPacketsClient) (*forwarding.Manager, error) {
				owner, err := forwarding.NewChecked(forwarding.Config{BatchSize: 1, ExternalProducer: true, DeferAdmission: true}, &teardownStats{}, nil, ctx, queue)
				if err == nil {
					owner.SetStream(stream)
				}
				return owner, err
			}}
			var selected ForwardingManagerFactory = factory
			if !checked {
				selected = legacyRouteFactory{factory}
			}
			var pending atomic.Int32
			manager, _, peer := startCheckedFactoryManager(t, selected, &pending)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, err := manager.WaitAcceptedMode(ctx)
			require.NoError(t, err)
			require.NotNil(t, manager.GetForwardingManager())
			require.EqualValues(t, 1, pending.Load())
			select {
			case batch := <-peer.packetBatches:
				require.EqualValues(t, 1, batch.Sequence)
			case <-ctx.Done():
				t.Fatal("ready forwarding owner did not send backlog")
			}
			if checked {
				require.EqualValues(t, 1, factory.checked.Load())
				require.Zero(t, factory.legacy.Load())
			} else {
				require.EqualValues(t, 1, factory.legacy.Load())
				require.Zero(t, factory.checked.Load())
			}
		})
	}
}
