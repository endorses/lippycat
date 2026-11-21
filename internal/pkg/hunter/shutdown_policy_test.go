//go:build hunter || all

package hunter

import (
	"context"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/stretchr/testify/require"
)

// Observe the actual blocked production call rather than inferring ordering
// from a sleep or a goroutine-launch notification. The held owner lock is the
// barrier under test; no production-only hook or alternate implementation runs.
func shutdownPolicyWaitBlocked(t *testing.T, function, lock string) {
	t.Helper()
	require.Eventually(t, func() bool {
		buffer := make([]byte, 1<<20)
		n := runtime.Stack(buffer, true)
		for _, stack := range strings.Split(string(buffer[:n]), "\n\n") {
			if strings.Contains(stack, function) && strings.Contains(stack, lock) {
				return true
			}
		}
		return false
	}, 5*time.Second, time.Millisecond, "production operation did not reach the held owner lock")
}

func shutdownPolicyOwner(t *testing.T) *Hunter {
	t.Helper()
	coordinator, err := huntershutdown.New(huntershutdown.Limits{}, nil)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	h := &Hunter{ctx: ctx, cancel: cancel, statsCollector: stats.New()}
	h.shutdown.Store(&hunterShutdownState{coordinator: coordinator})
	t.Cleanup(func() { cancel(); coordinator.Complete() })
	return h
}

func TestShutdownDoesNotRotateSettledExhaustedEventSession(t *testing.T) {
	spool, producer, policy, assigner := destinationProductionFixture(t, ^uint64(0)-1)
	event := assigner.Assign(events.NewDNSEvent(events.Envelope{Timestamp: time.Unix(100, 0), CaptureScope: events.CaptureScopeFiltered, Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 40000, DestinationPort: 53}}))
	batch, err := protoadapter.ToProtoBatch(policy.SourceNodeID, policy.ProducerSessionID, ^uint64(0), []events.Event{event}, nil, policy.SemanticRevision)
	require.NoError(t, err)
	result, err := spool.Enqueue(batch)
	require.NoError(t, err)
	require.True(t, result.Stored)
	require.NoError(t, spool.MarkOffered(policy.SourceNodeID, policy.ProducerSessionID, batch.BatchSequence))
	require.NoError(t, spool.AckOffered(policy.SourceNodeID, policy.ProducerSessionID, batch.BatchSequence))
	before := spool.CompletionSnapshot()
	require.Zero(t, before.Status.PendingRecords)
	h := shutdownPolicyOwner(t)
	h.config = Config{HunterID: producer.NodeID(), ForwardMode: "events", EventDestination: eventdest.Binding{DestinationID: policy.DestinationID, AuthoritySPKIFingerprint: policy.AuthoritySPKIFingerprint}}
	h.eventSpool = spool
	h.connectionManager = &connection.Manager{}
	h.eventForwarder, err = h.newEventForwarder(spool, producer.SessionID())
	require.NoError(t, err)
	oldForwarder := h.eventForwarder
	h.eventMu.Lock()
	unlock := sync.OnceFunc(h.eventMu.Unlock)
	done := make(chan struct{})
	go func() { defer close(done); h.resumeEventsAfterExhaustedDrain(^uint64(0)) }()
	t.Cleanup(func() {
		unlock()
		h.cancel()
		shutdownTestWait(t, done)
		if h.eventRuntime != nil {
			h.eventRuntime.Close()
		}
		if h.eventDispatcher != nil {
			require.NoError(t, h.eventDispatcher.Close(context.Background()))
		}
	})
	shutdownPolicyWaitBlocked(t, "(*Hunter).resumeEventsAfterExhaustedDrain", "sync.(*RWMutex).Lock")
	h.requestShutdown()
	unlock()
	// Observe either actual completion or the forbidden storage mutation, so
	// the regression reports identity reuse directly rather than timing out on
	// the fresh route's readiness wait.
	require.Eventually(t, func() bool {
		select {
		case <-done:
			return true
		default:
			current, _ := spool.SessionPolicy()
			return current.ProducerSessionID != policy.ProducerSessionID
		}
	}, 5*time.Second, time.Millisecond)
	afterPolicy, present := spool.SessionPolicy()
	require.True(t, present)
	require.Equal(t, policy, afterPolicy, "settled custody does not authorize a fresh producer after first stop")
	shutdownTestWait(t, done)
	require.Equal(t, before, spool.CompletionSnapshot())
	require.Same(t, oldForwarder, h.eventForwarder)
	require.Nil(t, h.eventRuntime)
	require.Nil(t, h.eventDispatcher)
	require.NoError(t, h.terminalError())
}

func TestShutdownFencesInFlightEventPolicyAtActualApply(t *testing.T) {
	h := shutdownPolicyOwner(t)
	h.config.ForwardMode = "events"
	var grants atomic.Uint64
	apply := func() error { grants.Add(1); return nil }
	require.NoError(t, h.ApplyPolicyChangeWithHistoricalReplay(apply, nil), "pre-stop valid publication remains allowed")
	require.EqualValues(t, 1, grants.Load())
	h.eventMu.Lock()
	unlock := sync.OnceFunc(h.eventMu.Unlock)
	done := make(chan error, 1)
	go func() { done <- h.ApplyPolicyChangeWithHistoricalReplay(apply, nil) }()
	t.Cleanup(unlock)
	shutdownPolicyWaitBlocked(t, "(*Hunter).ApplyPolicyChangeWithHistoricalReplay", "sync.(*RWMutex).RLock")
	h.requestShutdown()
	unlock()
	select {
	case err := <-done:
		require.ErrorContains(t, err, "authority change cannot be applied during hunter shutdown")
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight policy publication did not return")
	}
	require.EqualValues(t, 1, grants.Load(), "an earlier entry check cannot grant later publication")
	require.True(t, h.shutdown.Load().authorityRevoked.Load())
	require.False(t, h.shutdownEventPublicationAllowed())
	require.False(t, h.shutdownPublicationAllowed())
	require.ErrorIs(t, h.ctx.Err(), context.Canceled, "old accepted work cannot continue with an ignored authority change")
	require.ErrorContains(t, h.terminalError(), "authority change cannot be applied")
}
