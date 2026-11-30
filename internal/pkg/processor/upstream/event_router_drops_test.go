package upstream

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
)

type routerDropObserver interface {
	LockDropBoundary()
	HandleDroppedEventLocked(events.Event, time.Time)
	UnlockDropBoundary()
}

func TestEventRouterPreservesDispatcherDropsBeforeOlderEvents(t *testing.T) {
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: privateUpstreamSpoolRoot(t), Policy: eventspool.DropOldest})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	observer, ok := any(router).(routerDropObserver)
	require.True(t, ok, "the registered router must observe dispatcher queue losses")
	const node, session = "tap-node", "30313233343536373839616263646566"
	observer.LockDropBoundary()
	observer.HandleDroppedEventLocked(routedDNS(node, session, 4), time.Now())
	observer.HandleDroppedEventLocked(routedDNS(node, session, 3), time.Now())
	observer.UnlockDropBoundary()
	require.Empty(t, router.routes, "drop callbacks must not open spools")
	require.True(t, router.HasPendingDurableBatches(), "packet fallback must not strand buffered loss reports")
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS(node, session, 1)))
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS(node, session, 2)))
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS(node, session, 5)))
	batches := router.routes[eventRouteKey{node, session}].spool.Batches()
	require.Len(t, batches, 3)
	require.Empty(t, batches[0].GetStats().GetLosses())
	require.Empty(t, batches[1].GetStats().GetLosses())
	losses := batches[2].GetStats().GetLosses()
	require.Len(t, losses, 1)
	require.Equal(t, eventsv1.LossKind_LOSS_KIND_DISPATCH, losses[0].Kind)
	require.Equal(t, uint64(2), losses[0].Count)
	require.Equal(t, uint64(3), losses[0].EventSequenceRanges[0].First)
	require.Equal(t, uint64(4), losses[0].EventSequenceRanges[0].Last)
	require.Equal(t, LossSnapshot{Queue: 2}, router.Losses())
}

func TestEventRouterPreservesFirstLossCauseAndOldestCoverage(t *testing.T) {
	const node, session = "tap-node", "30313233343536373839616263646566"
	key := eventRouteKey{node, session}
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	router := &EventRouter{manager: &Manager{config: Config{ForwardMode: "events"}}}
	client, err := eventforwarding.New(eventforwarding.Config{
		SourceNodeID: node, ProducerSessionID: session, OnLoss: router.recordLoss,
	}, spool)
	require.NoError(t, err)
	sink, err := eventforwarding.NewSink(client, 1, 1)
	require.NoError(t, err)

	router.LockDropBoundary()
	router.HandleDroppedEventLocked(routedDNS(node, session, 5), time.Time{})
	router.HandleDroppedEventLocked(routedDNS(node, session, 3), time.Time{})
	router.HandleDroppedEventLocked(routedDNS(node, session, 4), time.Time{})
	router.UnlockDropBoundary()
	router.HandleFailedEvent(routedDNS(node, session, 1))
	router.HandleFailedEvent(routedDNS(node, session, 4)) // Already a queue loss.
	router.LockDropBoundary()
	router.HandleDroppedEventLocked(routedDNS(node, session, 1), time.Time{}) // Already a transport loss.
	router.UnlockDropBoundary()
	want := LossSnapshot{Queue: 3, Transport: 1}
	require.Equal(t, want, router.Losses())
	require.True(t, router.HasPendingDurableBatches())

	router.mu.Lock()
	router.adoptDrops(key, &eventRoute{sink: sink})
	router.mu.Unlock()
	require.Empty(t, router.pendingDrops)
	require.NoError(t, sink.HandleEvent(t.Context(), routedDNS(node, session, 2)))
	require.NoError(t, sink.HandleEvent(t.Context(), routedDNS(node, session, 6)))
	batches := spool.Batches()
	require.Len(t, batches, 2)
	for i, wantLoss := range []struct {
		kind               eventsv1.LossKind
		first, last, event uint64
	}{
		{eventsv1.LossKind_LOSS_KIND_TRANSPORT, 1, 1, 2},
		{eventsv1.LossKind_LOSS_KIND_DISPATCH, 3, 5, 6},
	} {
		batch := batches[i]
		require.Len(t, batch.GetEvents(), 1)
		require.Equal(t, wantLoss.event, batch.GetEvents()[0].GetEventSequence())
		losses := batch.GetStats().GetLosses()
		require.Len(t, losses, 1)
		require.Equal(t, wantLoss.kind, losses[0].GetKind())
		require.Equal(t, wantLoss.last-wantLoss.first+1, losses[0].GetCount())
		require.Len(t, losses[0].GetEventSequenceRanges(), 1)
		lost := losses[0].GetEventSequenceRanges()[0]
		require.Equal(t, wantLoss.first, lost.GetFirst())
		require.Equal(t, wantLoss.last, lost.GetLast())
	}
	require.Equal(t, want, router.Losses(), "sink adoption and carrier publication do not recount router outcomes")
}

func TestEventRouterFlushPersistsDropsWithoutAnExistingRoute(t *testing.T) {
	router, err := NewEventRouter(boundEventManager(t), EventRouterConfig{SpoolDirectory: privateUpstreamSpoolRoot(t), Policy: eventspool.DropOldest})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	failed, ok := any(router).(interface{ HandleFailedEvent(events.Event) })
	require.True(t, ok, "accepted events behind a terminal failure must retain exact loss coverage")
	const node, session = "tap-node", "30313233343536373839616263646566"
	failed.HandleFailedEvent(routedDNS(node, session, 1))
	require.NoError(t, router.Flush(context.Background()))
	batches := router.routes[eventRouteKey{node, session}].spool.Batches()
	require.Len(t, batches, 1)
	require.Empty(t, batches[0].Events)
	require.Equal(t, eventsv1.LossKind_LOSS_KIND_TRANSPORT, batches[0].Stats.Losses[0].Kind)
	require.Equal(t, uint64(1), batches[0].Stats.Losses[0].Count)
}

func TestEventRouterRouteFailureRetainsAssignedEvents(t *testing.T) {
	base := filepath.Join(privateUpstreamSpoolRoot(t), "spool")
	router, err := NewEventRouter(boundEventManager(t), EventRouterConfig{SpoolDirectory: base, Policy: eventspool.DropOldest})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	blockedChild := filepath.Join(base, identityPathPart("tap-node"))
	require.NoError(t, os.WriteFile(blockedChild, []byte("block spool creation"), 0600))
	const node, session = "tap-node", "30313233343536373839616263646566"
	err = router.HandleEvent(context.Background(), routedDNS(node, session, 1))
	var terminal interface{ TerminalSinkError() bool }
	require.ErrorAs(t, err, &terminal)
	require.True(t, terminal.TerminalSinkError())
	router.HandleFailedEvent(routedDNS(node, session, 2))
	require.NoError(t, os.Remove(blockedChild))
	require.NoError(t, router.Flush(context.Background()))
	batches := router.routes[eventRouteKey{node, session}].spool.Batches()
	require.Len(t, batches, 1)
	require.Equal(t, uint64(2), batches[0].Stats.Losses[0].Count)
	require.Equal(t, uint64(2), router.Losses().Transport)
}

func TestEventRouterRetiresDropOnlySession(t *testing.T) {
	router, err := NewEventRouter(boundEventManager(t), EventRouterConfig{SpoolDirectory: privateUpstreamSpoolRoot(t), Policy: eventspool.DropOldest})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	const node, session = "tap-node", "30313233343536373839616263646566"
	router.HandleFailedEvent(routedDNS(node, session, 1))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, router.DrainAndRetire(ctx, node, session), context.DeadlineExceeded)
	route := router.routes[eventRouteKey{node, session}]
	require.NotNil(t, route)
	require.Len(t, route.spool.Batches(), 1)
	require.NoError(t, route.spool.Ack(node, session, 1))
	require.NoError(t, router.DrainAndRetire(context.Background(), node, session))
	require.Empty(t, router.routes)
}

func TestEventRouterFlushCannotReopenRoutesAfterFailedClose(t *testing.T) {
	base := filepath.Join(privateUpstreamSpoolRoot(t), "spool")
	router, err := NewEventRouter(boundEventManager(t), EventRouterConfig{SpoolDirectory: base, Policy: eventspool.DropOldest})
	require.NoError(t, err)
	blockedChild := filepath.Join(base, identityPathPart("tap-node"))
	require.NoError(t, os.WriteFile(blockedChild, []byte("block spool creation"), 0600))
	router.HandleFailedEvent(routedDNS("tap-node", "30313233343536373839616263646566", 1))
	require.Error(t, router.Close(context.Background()))
	require.NoError(t, os.Remove(blockedChild))
	require.ErrorContains(t, router.Flush(context.Background()), "router is closed")
	require.Empty(t, router.routes)
	entries, err := os.ReadDir(base)
	require.NoError(t, err)
	for _, entry := range entries {
		if entry.IsDir() {
			require.Equal(t, destinationAccessGuardDirectory, entry.Name(), "closed router must not reopen producer children")
		}
	}
}
