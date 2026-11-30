//go:build hunter || all

package connection

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type queuedForwardingFactory struct{ queue chan *pipeline.PacketBatch }

func (f *queuedForwardingFactory) CreateForwardingManager(ctx context.Context, stream data.DataService_StreamPacketsClient) *forwarding.Manager {
	manager := forwarding.New(forwarding.Config{BatchSize: 1, ExternalProducer: true, DeferAdmission: true}, &teardownStats{}, nil, ctx, f.queue)
	manager.SetStream(stream)
	return manager
}

func TestBacklogAdmissionWaitsForPendingPolicy(t *testing.T) {
	for _, eventMode := range []bool{false, true} {
		t.Run(map[bool]string{false: "packets", true: "events"}[eventMode], func(t *testing.T) {
			peer := &candidateProcessor{eventMode: eventMode, packetBatches: make(chan *data.PacketBatch, 1), batches: make(chan *eventsv1.ProtocolEventBatch, 1)}
			dial := backlogPeerDialer(t, peer)
			cfg := failoverTestConfig("processor:55555")
			cfg.Failover.AttemptTimeout = 3 * time.Second
			if eventMode {
				cfg.ForwardMode = "events"
			}
			entered, release := make(chan struct{}), make(chan struct{})
			filters := &initializingFilterManager{initialize: func(context.Context, grpc.ClientConnInterface) error { return nil }, pending: func() error { close(entered); <-release; return nil }}
			queue := make(chan *pipeline.PacketBatch, 1)
			queue <- &pipeline.PacketBatch{Sequence: 1, Packets: []*pipeline.PacketEnvelope{{Data: []byte{1}}}}
			manager := New(cfg, &mockStatsCollector{}, filters, nil, &queuedForwardingFactory{queue: queue}, nil)
			manager.dialClient = dial
			if eventMode {
				client := testEventClient(t)
				result, err := client.Enqueue(&eventsv1.ProtocolEventBatch{SourceNodeId: "handover-hunter", ProducerSessionId: "capture-session", BatchSequence: 1, SemanticProfileRevision: 1, Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: "handover-hunter", ProducerSessionId: "capture-session", EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 1}}}}}})
				require.NoError(t, err)
				require.True(t, result.Stored)
				manager.SetEventForwarder(client)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var wg sync.WaitGroup
			manager.Start(ctx, &wg)
			stopped := make(chan struct{})
			go func() { wg.Wait(); close(stopped) }()
			released := false
			t.Cleanup(func() {
				if !released {
					close(release)
				}
				cancel()
				select {
				case <-stopped:
				case <-time.After(3 * time.Second):
					t.Error("connection generation did not stop")
				}
			})
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("policy publication did not start")
			}
			require.Never(t, func() bool { return len(peer.packetBatches) > 0 || len(peer.batches) > 0 }, 10*time.Millisecond, time.Millisecond)
			if !eventMode {
				require.Len(t, queue, 1, "unready generation must not dequeue backlog")
			}
			close(release)
			released = true
			readyCtx, readyCancel := context.WithTimeout(ctx, time.Second)
			defer readyCancel()
			_, err := manager.WaitAcceptedMode(readyCtx)
			require.NoError(t, err)
			if !eventMode {
				select {
				case batch := <-peer.packetBatches:
					require.Equal(t, uint64(1), batch.Sequence)
				case <-time.After(time.Second):
					t.Fatal("ready generation did not send backlog")
				}
			} else {
				select {
				case batch := <-peer.batches:
					require.Equal(t, uint64(1), batch.BatchSequence)
				case <-time.After(time.Second):
					t.Fatal("ready event generation did not send backlog")
				}
			}
		})
	}
}

func TestEventAdmissionRejectsReplacedProducerCapturedByStream(t *testing.T) {
	peer := &candidateProcessor{eventMode: true, batches: make(chan *eventsv1.ProtocolEventBatch, 1)}
	dial := backlogPeerDialer(t, peer)
	conn, err := dial("processor:55555", grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	manager := New(Config{HunterID: "handover-hunter"}, nil, nil, nil, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	manager.ctx = ctx
	manager.connCtx, manager.connCancel = context.WithCancel(ctx)
	manager.generation.Store(1)
	manager.eventClient = eventsv1.NewEventServiceClient(conn)
	manager.candidateKinds = []eventsv1.EventKind{1, 2, 3, 4, 5, 6, 7}
	old := testEventClient(t)
	result, err := old.Enqueue(&eventsv1.ProtocolEventBatch{SourceNodeId: "handover-hunter", ProducerSessionId: "capture-session", BatchSequence: 1, SemanticProfileRevision: 1, Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: "handover-hunter", ProducerSessionId: "capture-session", EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 1}}}}}})
	require.NoError(t, err)
	require.True(t, result.Stored)
	manager.SetEventForwarder(old)
	// startEventStreaming captures old and returns only after peer acceptance;
	// its Serve callback is still blocked behind the admission handoff.
	require.NoError(t, manager.startEventStreaming())
	replacement := testEventClient(t)
	manager.SetEventForwarder(replacement)
	require.ErrorContains(t, manager.eventSetupCommit(), "producer changed")
	require.True(t, old.HasPending(), "stale setup must preserve the old producer's custody")
	require.Empty(t, peer.batches, "replacing the producer must not release the captured old stream")
	manager.connCancel()
	manager.connWg.Wait()
	require.Empty(t, peer.batches)
}
