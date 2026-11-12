package upstream

import (
	"context"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
)

func TestReplayCustodyJoinsLocalTailWithoutRetiringSessionOrLiveSibling(t *testing.T) {
	manager := NewManager(Config{ForwardMode: "events"}, nil)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: t.TempDir(), Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	const node, sibling, session = "tap-node", "remote-live", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 1)))
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(sibling, session, 1)))
	router.mu.Lock()
	local := router.routes[eventRouteKey{nodeID: node, sessionID: session}]
	remote := router.routes[eventRouteKey{nodeID: sibling, sessionID: session}]
	router.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- router.WaitForSourceCustody(ctx, node) }()
	select {
	case err := <-done:
		t.Fatalf("custody completed without receiver acknowledgement: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	require.NoError(t, local.spool.Ack(node, session, 1))
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("local custody did not settle independently of live sibling")
	}
	require.True(t, remote.spool.HasPending())
	router.mu.Lock()
	require.Same(t, local, router.routes[eventRouteKey{nodeID: node, sessionID: session}])
	require.False(t, local.retiring)
	router.mu.Unlock()
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(node, session, 2)), "the next pass retains the same session route")
	canceled, stop := context.WithCancel(t.Context())
	stop()
	require.ErrorIs(t, router.WaitForSourceCustody(canceled, node), context.Canceled)
	require.True(t, local.spool.HasPending(), "canceled wait cannot retire unacknowledged evidence")
}
