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
	"google.golang.org/grpc/test/bufconn"
)

func TestAcknowledgedHeartbeatsPreserveLifecycleAndIndependentFaults(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	listener := bufconn.Listen(1024 * 1024)
	peer := &healthAcknowledgingPeer{reports: make(chan management.HunterStatus, 1)}
	server := grpc.NewServer()
	management.RegisterManagementServiceServer(server, peer)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })
	conn, err := grpc.NewClient("passthrough:///health", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return listener.DialContext(ctx)
	}))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	var activated, authorized, sourceFault, terminalFault atomic.Bool
	activated.Store(true)
	authorized.Store(true)
	m := &Manager{ctx: ctx, connCtx: ctx, config: Config{
		HunterID: "health-edge", HasTerminalFault: terminalFault.Load,
		HasSourceFault: sourceFault.Load, CaptureActivated: activated.Load,
		CaptureAuthorityAllowed: func(time.Time) bool { return authorized.Load() },
	}, statsCollector: &mockStatsCollector{}, filterManager: &mockFilterManager{}, mgmtClient: management.NewManagementServiceClient(conn), heartbeatTicks: make(chan time.Time)}
	m.connWg.Add(1)
	go m.sendHeartbeats()
	t.Cleanup(func() { cancel(); m.connWg.Wait() })
	observe := func(state, reason string, want management.HunterStatus) {
		t.Helper()
		m.setSelection(state, "processor", reason)
		before := m.Status()
		// This waits for the real peer's exact acknowledgement, rather than
		// merely evaluating the local status projection.
		for range 2 {
			require.NoError(t, m.PublishHeartbeat(ctx))
			select {
			case status := <-peer.reports:
				require.Equal(t, want, status)
			case <-ctx.Done():
				t.Fatal("peer did not observe heartbeat")
			}
			require.Equal(t, before, m.Status(), "healthy transport must not rewrite lifecycle or failure reason")
			require.Equal(t, want, m.calculateStatus())
		}
	}
	for _, state := range []string{"connecting", "negotiating", "retrying", "waiting"} {
		observe(state, "authorization negotiation remains incomplete", management.HunterStatus_STATUS_WARNING)
	}
	observe("connected", "registration and ingress ready", management.HunterStatus_STATUS_HEALTHY)
	activated.Store(false)
	observe("connected", "source setup pending", management.HunterStatus_STATUS_WARNING)
	activated.Store(true)
	authorized.Store(false)
	observe("connected", "capture authority expired", management.HunterStatus_STATUS_WARNING)
	authorized.Store(true)
	observe("connected", "authority renewed", management.HunterStatus_STATUS_HEALTHY)
	sourceFault.Store(true)
	observe("connected", "source failed while retained output drains", management.HunterStatus_STATUS_ERROR)
	observe("stopping", "joining source cleanup", management.HunterStatus_STATUS_ERROR)
	sourceFault.Store(false)
	terminalFault.Store(true)
	observe("connected", "first producer or durability failure", management.HunterStatus_STATUS_ERROR)
	observe("stopping", "joining failed owner", management.HunterStatus_STATUS_ERROR)
	terminalFault.Store(false)
	observe("stopping", "ordinary shutdown", management.HunterStatus_STATUS_STOPPING)

	// A failed packet/policy lane can retire the route before the heartbeat
	// lane finishes. An obsolete callback must not degrade its successor, but
	// a current retirement must stay warning even while ACKs still arrive.
	m.generation.Store(2)
	m.markGenerationDisconnected(1)
	observe("connected", "successor route ready", management.HunterStatus_STATUS_HEALTHY)
	m.markGenerationDisconnected(2)
	observe("connected", "retired route workers joining", management.HunterStatus_STATUS_WARNING)
	terminalFault.Store(true)
	observe("connected", "retired route with terminal source fault", management.HunterStatus_STATUS_ERROR)
}

func TestCancelledForwardingGenerationCannotRemainHealthyDuringCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	m := &Manager{ctx: t.Context(), connCtx: ctx}
	m.setSelection("connected", "processor", "registration and ingress ready")
	require.Equal(t, management.HunterStatus_STATUS_HEALTHY, m.calculateStatus())
	cancel()
	require.Equal(t, management.HunterStatus_STATUS_WARNING, m.calculateStatus())
	require.Equal(t, "connected", m.Status().State, "health must not mutate the selection owner's cleanup state")
	m.markStopping()
	require.Equal(t, management.HunterStatus_STATUS_STOPPING, m.calculateStatus())
}
