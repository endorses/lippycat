package upstream

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
)

const retentionNode, retentionSession = "retained", "30313233343536373839616263646566"

func blockedRetentionFixture(t *testing.T) (*EventRouter, *eventspool.Spool, eventspool.Config, *manualclock.Clock, string) {
	t.Helper()
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "root"), DestinationAccess: explicitDestinationIntent(destinationaccess.Blocked)})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	clock := manualclock.New()
	config := router.spoolConfig(t.TempDir())
	config.MaxAge, config.Clock = time.Second, clock.Now
	spool, err := eventspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	require.NoError(t, spool.BindSessionPolicy(router.sessionPolicy(retentionNode, retentionSession)))
	batch, err := protoadapter.ToProtoBatch(retentionNode, retentionSession, 1, []events.Event{routedDNS(retentionNode, retentionSession, 1)}, nil, 1)
	require.NoError(t, err)
	result, err := spool.Enqueue(batch)
	require.NoError(t, err)
	require.True(t, result.Stored)
	files, err := filepath.Glob(filepath.Join(config.Directory, "*.eventbatch"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	return router, spool, config, clock, files[0]
}

func runBlockedRetentionTest(t *testing.T, router *EventRouter, spool *eventspool.Spool) (*eventRoute, chan time.Time, <-chan struct{}, context.Context) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	route := &eventRoute{spool: spool, cancel: cancel, done: make(chan struct{}), drained: make(chan struct{}), accepting: true}
	ticks := make(chan time.Time)
	go func() { defer close(route.done); router.maintainBlockedRoute(ctx, route, ticks) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-route.done:
		case <-time.After(3 * time.Second):
			t.Error("retention worker did not join")
		}
	})
	return route, ticks, route.done, ctx
}

func TestBlockedRouteRetentionExpiresWithoutConnectionOrProduction(t *testing.T) {
	router, spool, config, clock, record := blockedRetentionFixture(t)
	require.False(t, router.manager.IsConnected())
	route, ticks, joined, ctx := runBlockedRetentionTest(t, router, spool)
	clock.Advance(2 * time.Second)
	ticks <- clock.Now()
	require.Eventually(t, func() bool { return spool.Status().PendingRecords == 0 }, time.Second, time.Millisecond)
	require.Equal(t, 1, spool.Status().PendingLosses)
	_, err := os.Stat(record)
	require.ErrorIs(t, err, os.ErrNotExist)
	offered, err := spool.OfferedThrough(retentionNode, retentionSession)
	require.NoError(t, err)
	require.Zero(t, offered)
	require.NoError(t, ctx.Err())
	// Join before closing, then prove exact coverage survived disk recovery
	// after the payload file was removed.
	route.cancel()
	select {
	case <-joined:
	case <-time.After(3 * time.Second):
		t.Fatal("retention worker did not join")
	}
	require.NoError(t, spool.Close())
	recovered, err := eventspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, recovered.Close()) })
	require.Equal(t, 1, recovered.Status().PendingLosses)
	result, err := recovered.FlushPendingLosses(retentionNode, retentionSession, 2, 1)
	require.NoError(t, err)
	require.True(t, result.Stored)
	carrier := recovered.Batches()[0]
	require.Empty(t, carrier.Events)
	require.EqualValues(t, 1, carrier.Stats.Losses[0].Count)
	require.Equal(t, []*eventsv1.SequenceRange{{First: 1, Last: 1}}, carrier.Stats.Losses[0].EventSequenceRanges)
}

func TestBlockedRouteRetentionCapacityPreservesExpiredPayload(t *testing.T) {
	router, spool, config, clock, record := blockedRetentionFixture(t)
	// Fill the public bounded loss ledger with disjoint ranges; expiring the
	// original sequence would require one more, which must fail before deletion.
	ranges := make([]*eventsv1.SequenceRange, 65536)
	for i := range ranges {
		sequence := uint64(i)*2 + 4
		ranges[i] = &eventsv1.SequenceRange{First: sequence, Last: sequence}
	}
	_, err := spool.RetainLosses([]*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: uint64(len(ranges)), SourceNodeId: retentionNode, ProducerSessionId: retentionSession, EventSequenceRanges: ranges}})
	require.NoError(t, err)
	before := destinationOwnerFiles(t, config.Directory)
	clock.Advance(2 * time.Second)
	route, ticks, joined, ctx := runBlockedRetentionTest(t, router, spool)
	ticks <- clock.Now()
	select {
	case <-joined:
	case <-time.After(3 * time.Second):
		t.Fatal("capacity failure did not stop retention worker")
	}
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.False(t, route.beginHandle())
	require.Equal(t, 1, spool.Status().PendingRecords)
	require.Equal(t, before, destinationOwnerFiles(t, config.Directory))
	_, err = os.Stat(record)
	require.NoError(t, err)
}

func TestBlockedRouteRetentionCommitFailurePreservesExpiredPayload(t *testing.T) {
	router, spool, config, clock, record := blockedRetentionFixture(t)
	journals, err := filepath.Glob(filepath.Join(config.Directory, "journal*.log"))
	require.NoError(t, err)
	require.Len(t, journals, 1)
	journal := journals[0]
	backup := journal + ".retention-test-backup"
	require.NoError(t, os.Rename(journal, backup))
	require.NoError(t, os.Mkdir(journal, 0700))
	defer func() { require.NoError(t, os.Remove(journal)); require.NoError(t, os.Rename(backup, journal)) }()
	before := destinationOwnerFiles(t, config.Directory)
	clock.Advance(2 * time.Second)
	route, ticks, joined, ctx := runBlockedRetentionTest(t, router, spool)
	ticks <- clock.Now()
	select {
	case <-joined:
	case <-time.After(3 * time.Second):
		t.Fatal("commit failure did not stop retention worker")
	}
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.False(t, route.beginHandle())
	require.Equal(t, 1, spool.Status().PendingRecords)
	require.Zero(t, spool.Status().PendingLosses)
	require.Equal(t, before, destinationOwnerFiles(t, config.Directory))
	_, err = os.Stat(record)
	require.NoError(t, err)
}

func TestBlockedRouteRetentionCleanupFailureRemainsLive(t *testing.T) {
	router, spool, _, clock, record := blockedRetentionFixture(t)
	require.NoError(t, os.Remove(record))
	require.NoError(t, os.Mkdir(record, 0700))
	require.NoError(t, os.WriteFile(filepath.Join(record, "cleanup-blocker"), []byte("x"), 0600))
	route, ticks, joined, ctx := runBlockedRetentionTest(t, router, spool)
	clock.Advance(2 * time.Second)
	ticks <- clock.Now()
	require.Eventually(t, func() bool { return spool.Status().PendingRecords == 0 && spool.Status().CleanupError != "" }, time.Second, time.Millisecond)
	require.NoError(t, ctx.Err())
	require.True(t, route.beginHandle())
	route.endHandle()
	require.Equal(t, 1, spool.Status().PendingLosses)
	require.NoError(t, os.RemoveAll(record))
	ticks <- clock.Now()
	require.Eventually(t, func() bool { return spool.Status().CleanupError == "" }, time.Second, time.Millisecond)
	require.NoError(t, ctx.Err())
	route.cancel()
	select {
	case <-joined:
	case <-time.After(3 * time.Second):
		t.Fatal("cleanup worker did not join")
	}
}

func TestBlockedRouteRetentionClassifiesCleanupOnly(t *testing.T) {
	cleanup := &eventspool.CleanupError{Operation: "remove expired record", Path: "record", Err: errors.New("cleanup unavailable")}
	for _, test := range []struct {
		name  string
		err   error
		retry bool
	}{
		{"cleanup", cleanup, true},
		{"wrapped_cleanup", fmt.Errorf("retention: %w", cleanup), true},
		{"joined_cleanup", errors.Join(cleanup, cleanup), true},
		{"joined_storage", errors.Join(cleanup, errors.New("append failed")), false},
		{"durability", errors.Join(cleanup, eventspool.ErrDurabilityUncertain), false},
		{"checkpoint", errors.Join(cleanup, eventspool.ErrCheckpointRequired), false},
		{"uncertain_commit", &securestore.CommitError{Outcome: securestore.Uncertain, Op: "replace", Err: cleanup}, false},
		{"none", nil, false},
	} {
		t.Run(test.name, func(t *testing.T) { require.Equal(t, test.retry, retentionCleanupOnly(test.err)) })
	}
}

func TestBlockedRouteRetentionFailureAccountsAssignedEventsAndSurfaces(t *testing.T) {
	manager := boundEventManager(t)
	config := EventRouterConfig{SpoolDirectory: filepath.Join(t.TempDir(), "root")}
	router, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	require.NoError(t, router.HandleEvent(t.Context(), routedDNS(retentionNode, retentionSession, 1)))
	router.mu.Lock()
	route := router.routes[eventRouteKey{retentionNode, retentionSession}]
	router.mu.Unlock()
	fault := errors.New("retention cannot preserve additional exact coverage")
	route.fail(fault)
	t.Cleanup(func() {
		err := router.Close(context.Background())
		if err != nil {
			require.ErrorIs(t, err, fault)
		}
	})
	err = router.HandleEvent(t.Context(), routedDNS(retentionNode, retentionSession, 2))
	var terminal interface{ TerminalSinkError() bool }
	require.ErrorAs(t, err, &terminal)
	require.True(t, terminal.TerminalSinkError())
	require.ErrorIs(t, err, fault)
	require.EqualValues(t, 1, router.Losses().Transport)
	require.ErrorIs(t, router.Flush(t.Context()), fault)
	batches := route.spool.Batches()
	require.Len(t, batches, 2)
	require.Empty(t, batches[1].Events)
	require.Equal(t, []*eventsv1.SequenceRange{{First: 2, Last: 2}}, batches[1].Stats.Losses[0].EventSequenceRanges)
	require.ErrorIs(t, router.DrainAndRetire(t.Context(), retentionNode, retentionSession), fault)
	require.ErrorIs(t, router.Close(t.Context()), fault)
	select {
	case <-route.done:
	default:
		t.Fatal("route close did not join maintenance and sending")
	}
	// Closing a failed route still releases the root owner after joining it.
	recovered, err := NewEventRouter(manager, config)
	require.NoError(t, err)
	require.NoError(t, recovered.Close(t.Context()))
}
