//go:build hunter || all

package connection

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func TestTerminalFaultHealthPrecedesCancellationAndPressure(t *testing.T) {
	for _, stopping := range []bool{false, true} {
		for _, drops := range []uint64{0, 50} {
			ctx, cancel := context.WithCancel(context.Background())
			if stopping {
				cancel()
			}
			defer cancel()
			var fault atomic.Bool
			m := &Manager{ctx: ctx, config: Config{HasTerminalFault: fault.Load}, statsCollector: &mockStatsCollector{captured: 100, dropped: drops}}
			m.setSelection("connected", "", "")
			fault.Store(true)
			require.Equal(t, management.HunterStatus_STATUS_ERROR, m.calculateStatus())
			fault.Store(false)
			want := management.HunterStatus_STATUS_HEALTHY
			if drops > 0 {
				want = management.HunterStatus_STATUS_WARNING
			}
			if stopping {
				want = management.HunterStatus_STATUS_STOPPING
			}
			require.Equal(t, want, m.calculateStatus(), "false provider preserves existing classification")
		}
	}
}

type healthAcknowledgingPeer struct {
	management.UnimplementedManagementServiceServer
	reports chan management.HunterStatus
}

func (p *healthAcknowledgingPeer) Heartbeat(stream management.ManagementService_HeartbeatServer) error {
	for {
		report, err := stream.Recv()
		if err != nil {
			return err
		}
		if err := stream.Send(&management.ProcessorHeartbeat{TimestampNs: report.TimestampNs, Status: management.ProcessorStatus_PROCESSOR_HEALTHY}); err != nil {
			return err
		}
		select {
		case p.reports <- report.Status:
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
}

func TestHealthyHeartbeatAcknowledgementsCannotEraseTerminalFault(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	peer := &healthAcknowledgingPeer{reports: make(chan management.HunterStatus, 1)}
	server := grpc.NewServer()
	management.RegisterManagementServiceServer(server, peer)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	ctx, cancel := context.WithCancel(context.Background())
	ticks := make(chan time.Time)
	var fault atomic.Bool
	m := &Manager{ctx: ctx, connCtx: ctx, config: Config{HunterID: "edge", HasTerminalFault: fault.Load}, statsCollector: &mockStatsCollector{captured: 100}, filterManager: &mockFilterManager{}, mgmtClient: management.NewManagementServiceClient(conn), heartbeatTicks: ticks}
	m.setSelection("connected", "", "")
	m.connWg.Add(1)
	go m.sendHeartbeats()
	t.Cleanup(func() { cancel(); m.connWg.Wait() })
	observe := func(want management.HunterStatus) {
		t.Helper()
		select {
		case ticks <- time.Now():
		case <-time.After(3 * time.Second):
			t.Fatal("heartbeat did not accept observation tick")
		}
		select {
		case got := <-peer.reports:
			require.Equal(t, want, got)
		case <-time.After(3 * time.Second):
			t.Fatal("peer did not acknowledge heartbeat")
		}
	}
	observe(management.HunterStatus_STATUS_HEALTHY)
	fault.Store(true)
	observe(management.HunterStatus_STATUS_ERROR)
	observe(management.HunterStatus_STATUS_ERROR)
	require.Equal(t, management.HunterStatus_STATUS_ERROR, m.calculateStatus())
}
