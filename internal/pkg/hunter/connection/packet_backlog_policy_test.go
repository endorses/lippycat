//go:build hunter || all

package connection

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/test/bufconn"
)

func backlogPeerDialer(t *testing.T, peer interface {
	management.ManagementServiceServer
	data.DataServiceServer
	eventsv1.EventServiceServer
}) func(string, ...grpc.DialOption) (*grpc.ClientConn, error) {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	management.RegisterManagementServiceServer(server, peer)
	data.RegisterDataServiceServer(server, peer)
	eventsv1.RegisterEventServiceServer(server, peer)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })
	return func(_ string, options ...grpc.DialOption) (*grpc.ClientConn, error) {
		// Registration inspects the gRPC target for its local IP. A numeric
		// target keeps the in-memory fixture independent of the host resolver.
		return grpc.NewClient("127.0.0.1:1", append(options, grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return listener.DialContext(ctx)
		}))...)
	}
}

type pausedBacklogPeer struct {
	candidateProcessor
	initial chan *data.PacketBatch
	resume  <-chan struct{}
	batches chan *data.PacketBatch
}

func (p *pausedBacklogPeer) StreamPackets(stream data.DataService_StreamPacketsServer) error {
	probe, err := stream.Recv()
	if err != nil {
		return err
	}
	select {
	case p.initial <- probe:
	case <-stream.Context().Done():
		return stream.Context().Err()
	}
	if err := stream.Send(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE}); err != nil {
		return err
	}
	select {
	case <-p.resume:
	case <-stream.Context().Done():
		return stream.Context().Err()
	}
	if err := stream.Send(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME}); err != nil {
		return err
	}
	for {
		batch, err := stream.Recv()
		if err != nil {
			return err
		}
		select {
		case p.batches <- batch:
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
}

func TestPacketBacklogRequiresPendingPolicyAndInitialFlow(t *testing.T) {
	for _, order := range []string{"resume_before_policy", "policy_before_resume"} {
		t.Run(order, func(t *testing.T) {
			resume := make(chan struct{})
			peer := &pausedBacklogPeer{initial: make(chan *data.PacketBatch, 1), resume: resume, batches: make(chan *data.PacketBatch, 2)}
			dial := backlogPeerDialer(t, peer)

			memory := make(chan *pipeline.PacketBatch, 1)
			memory <- &pipeline.PacketBatch{Sequence: 7, Packets: []*pipeline.PacketEnvelope{{Data: []byte("memory")}}}
			diskDir := t.TempDir()
			counters := stats.New()
			factory := &checkedRouteFactory{create: func(ctx context.Context, stream data.DataService_StreamPacketsClient) (*forwarding.Manager, error) {
				owner, err := forwarding.NewChecked(forwarding.Config{
					BatchSize: 1, DeferAdmission: true, ExternalProducer: true,
					DiskBufferEnabled: true, DiskBufferDir: diskDir, DiskBufferMaxSize: 1 << 20,
				}, counters, nil, ctx, memory)
				if err != nil {
					return owner, err
				}
				_, err = owner.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte("disk")})
				if err != nil {
					return owner, err
				}
				owner.SendBatch()
				owner.SetStream(stream)
				return owner, nil
			}}
			entered, release := make(chan struct{}), make(chan struct{})
			finishPolicy := sync.OnceFunc(func() { close(release) })
			defer finishPolicy()
			filters := &initializingFilterManager{initialize: func(context.Context, grpc.ClientConnInterface) error { return nil }, pending: func() error {
				close(entered)
				<-release
				return nil
			}}
			cfg := failoverTestConfig("processor:55555")
			cfg.Failover.AttemptTimeout = 3 * time.Second
			m := New(cfg, counters, filters, nil, factory, nil)
			m.dialClient = dial
			runPacketReadyManager(t, m)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			select {
			case <-entered:
			case <-ctx.Done():
				t.Fatal("pending policy did not start")
			}
			probe := <-peer.initial
			require.Equal(t, cfg.HunterID, probe.HunterId)
			require.Zero(t, probe.Sequence)
			require.Empty(t, probe.Packets)
			owner := m.GetForwardingManager()
			require.NotNil(t, owner)
			require.True(t, owner.IsPaused())
			require.Len(t, memory, 1)
			require.EqualValues(t, 1, owner.GetDiskBufferMetrics().PendingBatches)

			awaitReady := func() {
				t.Helper()
				mode, err := m.WaitAcceptedMode(ctx)
				require.NoError(t, err)
				require.Equal(t, management.ForwardingMode_FORWARDING_MODE_PACKETS, mode)
			}
			checkHeld := func() {
				t.Helper()
				require.Never(t, func() bool {
					return len(peer.batches) > 0 || len(memory) != 1 || owner.GetDiskBufferMetrics().PendingBatches != 1 || counters.GetForwarded() != 0
				}, 20*time.Millisecond, time.Millisecond)
			}
			if order == "resume_before_policy" {
				close(resume)
				require.Eventually(t, func() bool { return owner.GetFlowControlState() == data.FlowControl_FLOW_RESUME }, time.Second, time.Millisecond)
				checkHeld()
				require.Empty(t, m.modeReady)
				finishPolicy()
				awaitReady()
			} else {
				finishPolicy()
				awaitReady()
				checkHeld()
				close(resume)
			}

			for _, want := range []struct {
				sequence uint64
				payload  string
			}{{7, "memory"}, {1, "disk"}} {
				select {
				case batch := <-peer.batches:
					require.Equal(t, want.sequence, batch.Sequence)
					require.Len(t, batch.Packets, 1)
					require.Equal(t, want.payload, string(batch.Packets[0].Data))
				case <-ctx.Done():
					t.Fatal("backlog did not drain after both admission barriers cleared")
				}
			}
			require.NoError(t, owner.WaitDelivery(ctx))
			require.Empty(t, memory)
			require.Zero(t, owner.GetDiskBufferMetrics().PendingBatches)
			require.EqualValues(t, 2, counters.GetForwarded())
			require.Zero(t, counters.GetDropped())
		})
	}
}
