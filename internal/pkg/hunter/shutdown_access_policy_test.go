//go:build all

package hunter

import (
	"context"
	"sync"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/stretchr/testify/require"
)

func TestShutdownRefusesEarlierAuthenticatedPacketEnable(t *testing.T) {
	h, spool, _, conn := packetAccessOwnerFixture(t, destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}, true)
	coordinator, err := huntershutdown.New(huntershutdown.Limits{}, nil)
	require.NoError(t, err)
	h.shutdown.Store(&hunterShutdownState{coordinator: coordinator})
	t.Cleanup(coordinator.Complete)
	attempt := packetAccessAttempt(t, h, spool)
	before := spool.Status()
	require.Equal(t, destinationaccess.Blocked, before.DestinationAccess.Mode)
	require.Empty(t, authenticatePacketOwner(t, attempt, conn), "fresh signed grant is genuinely established before first stop")
	h.requestShutdown()
	require.ErrorContains(t, attempt.Accepted(), "authority change cannot be applied during hunter shutdown")
	after := spool.Status()
	require.Equal(t, before.DestinationAccess, after.DestinationAccess)
	require.Equal(t, before.Identity, after.Identity)
	require.Equal(t, before.LastSequence, after.LastSequence)
	require.Equal(t, before.AckedSequence, after.AckedSequence)
	require.True(t, h.shutdown.Load().authorityRevoked.Load())
	require.False(t, h.packetDestinationProductionAllowed())
}

func TestShutdownRefusesEarlierAuthenticatedEventEnable(t *testing.T) {
	config, _, conn := newHunterAccessConfig(t)
	config.EventDestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}
	old := initializeAccessHunter(t, config)
	blocked := old.eventSpool.Status().DestinationAccess
	old.cancel()
	closeDNSEventPipeline(t, old)
	config.EventDestinationAccess = destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}
	h := initializeAccessHunter(t, config)
	coordinator, err := huntershutdown.New(huntershutdown.Limits{}, nil)
	require.NoError(t, err)
	h.shutdown.Store(&hunterShutdownState{coordinator: coordinator})
	t.Cleanup(coordinator.Complete)
	require.Equal(t, blocked, h.eventSpool.Status().DestinationAccess)
	before := h.eventSpool.CompletionSnapshot()
	attempt, err := h.prepareEventAccess(h.eventForwarder)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	bound, err := eventdest.WithBinding(ctx, h.config.EventDestination)
	require.NoError(t, err)
	stream, err := eventsv1.NewEventServiceClient(conn).StreamEvents(bound)
	require.NoError(t, err)
	proved, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	done := make(chan error, 1)
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		done <- h.eventForwarder.ServeNegotiated(ctx, stream, cancel, protoadapter.SupportedKinds(false), func() error { close(proved); <-release; return attempt.Accepted() })
	}()
	t.Cleanup(func() { unblock(); cancel(); shutdownTestWait(t, joined) })
	shutdownTestWait(t, proved) // Only actual verified TLS peer acceptance reaches this callback.
	h.requestShutdown()
	unblock()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "authority change cannot be applied during hunter shutdown")
	case <-time.After(5 * time.Second):
		t.Fatal("late event enable callback did not settle")
	}
	require.Equal(t, before, h.eventSpool.CompletionSnapshot(), "late stream readiness cannot enable blocked retained custody or replace identity")
	require.True(t, h.shutdown.Load().authorityRevoked.Load())
	require.False(t, h.eventDestinationProductionAllowed())
}
