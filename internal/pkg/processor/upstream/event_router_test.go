package upstream

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
)

// privateUpstreamSpoolRoot provisions the explicit private root required by
// the durable shared destination owner, independently of TempDir's platform mode.
func privateUpstreamSpoolRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0700))
	return root
}

func routedDNS(node, session string, sequence uint64) events.Event {
	env := events.Envelope{
		Timestamp: time.Unix(1, 0), EventID: events.DeliveryEventID(node, session, sequence),
		ProducerSessionID: session, EventSequence: sequence, NodeID: node,
		Flow:         events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.2"), SourcePort: 1234, DestinationPort: 53},
		CaptureScope: events.CaptureScopeFull,
	}
	return events.NewDNSEvent(env)
}

func TestEventRouterPersistsIndependentProducerSessions(t *testing.T) {
	dir := privateUpstreamSpoolRoot(t)
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)

	require.NoError(t, router.HandleEvent(context.Background(), routedDNS("tap-node", "30313233343536373839616263646566", 1)))
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS("other-node", "31313233343536373839616263646566", 1)))

	first, err := filepath.Glob(filepath.Join(dir, identityPathPart("tap-node"), identityPathPart("30313233343536373839616263646566"), "*.eventbatch"))
	require.NoError(t, err)
	second, err := filepath.Glob(filepath.Join(dir, identityPathPart("other-node"), identityPathPart("31313233343536373839616263646566"), "*.eventbatch"))
	require.NoError(t, err)
	require.Len(t, first, 1)
	require.Len(t, second, 1)
	info, err := os.Stat(first[0])
	require.NoError(t, err)
	require.Positive(t, info.Size())
	require.NoError(t, router.Close(context.Background()))

	recovered, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, recovered.Close(context.Background())) })
	require.Len(t, recovered.routes, 2, "startup must resume every unacknowledged producer route")
	require.True(t, recovered.HasPendingDurableBatches())
}

func TestEventRouterAdvancesOnceAfterCommittedCleanupFailure(t *testing.T) {
	const (
		node    = "tap-node"
		session = "30313233343536373839616263646566"
	)
	manager := boundEventManager(t)

	// Measure two ordinary records so the real route below is guaranteed to
	// replace old records when the third record also inherits eviction losses.
	calibrationDir := privateUpstreamSpoolRoot(t)
	calibration, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: calibrationDir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	for sequence := uint64(1); sequence <= 2; sequence++ {
		require.NoError(t, calibration.HandleEvent(context.Background(), routedDNS(node, session, sequence)))
	}
	calibrationRecords, err := filepath.Glob(filepath.Join(calibrationDir, identityPathPart(node), identityPathPart(session), "*.eventbatch"))
	require.NoError(t, err)
	require.Len(t, calibrationRecords, 2)
	var maxBytes uint64
	for _, path := range calibrationRecords {
		info, statErr := os.Stat(path)
		require.NoError(t, statErr)
		maxBytes += uint64(info.Size())
	}
	require.NoError(t, calibration.Close(context.Background()))

	dir := privateUpstreamSpoolRoot(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: dir, MaxBytes: maxBytes, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	for sequence := uint64(1); sequence <= 2; sequence++ {
		require.NoError(t, router.HandleEvent(context.Background(), routedDNS(node, session, sequence)))
	}

	routeDir := filepath.Join(dir, identityPathPart(node), identityPathPart(session))
	records, err := filepath.Glob(filepath.Join(routeDir, "*.eventbatch"))
	require.NoError(t, err)
	require.Len(t, records, 2)
	// A non-empty directory at the victim pathname makes the post-commit
	// os.Remove fail without relying on eventspool's private fault hooks.
	require.NoError(t, os.Remove(records[0]))
	require.NoError(t, os.Mkdir(records[0], 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(records[0], "blocker"), []byte("x"), 0o600))

	require.NoError(t, router.HandleEvent(context.Background(), routedDNS(node, session, 3)), "cleanup failure follows a committed enqueue and must not retry the event")
	router.mu.Lock()
	route := router.routes[eventRouteKey{nodeID: node, sessionID: session}]
	router.mu.Unlock()
	require.NotNil(t, route)
	require.NotEmpty(t, route.spool.Status().CleanupError)
	batches := route.spool.Batches()
	require.Len(t, batches, 1)
	require.Equal(t, uint64(3), batches[0].GetBatchSequence())
	require.Equal(t, uint64(3), batches[0].GetFirstEventSequence())
	require.Equal(t, uint64(3), batches[0].GetLastEventSequence())
	require.Len(t, batches[0].GetStats().GetLosses(), 1)
	require.Equal(t, []*eventsv1.SequenceRange{{First: 1, Last: 2}}, batches[0].GetStats().GetLosses()[0].GetEventSequenceRanges())
}

func TestEventRouterRejectsRecoveredSessionPolicyMismatch(t *testing.T) {
	dir := privateUpstreamSpoolRoot(t)
	manager := boundEventManager(t)
	reliable := EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}
	router, err := NewEventRouter(manager, reliable)
	require.NoError(t, err)
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS("tap-node", "30313233343536373839616263646566", 1)))
	require.NoError(t, router.Close(context.Background()))

	memoryOnly := reliable
	memoryOnly.Profile = eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY
	_, err = NewEventRouter(manager, memoryOnly)
	require.ErrorContains(t, err, "pending records use policy")
}

func TestEventRouterRecoversFinalBatchAsDrainOnly(t *testing.T) {
	const (
		node    = "tap-final"
		session = "30313233343536373839616263646566"
	)
	dir := privateUpstreamSpoolRoot(t)
	routeDir := filepath.Join(dir, identityPathPart(node), identityPathPart(session))
	manager := boundEventManager(t)
	fixture := &EventRouter{config: EventRouterConfig{Destination: manager.config.EventDestination}}
	spool, err := eventspool.Open(fixture.spoolConfig(routeDir))
	require.NoError(t, err)
	require.NoError(t, spool.BindSessionPolicy(fixture.sessionPolicy(node, session)))
	batch, err := protoadapter.ToProtoBatch(node, session, ^uint64(0), []events.Event{routedDNS(node, session, ^uint64(0))}, nil, 1)
	require.NoError(t, err)
	result, err := spool.Enqueue(batch)
	require.NoError(t, err)
	require.True(t, result.Stored)
	require.NoError(t, spool.Close())
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	route := router.routes[eventRouteKey{nodeID: node, sessionID: session}]
	require.NotNil(t, route)
	require.False(t, route.accepting)
	require.True(t, route.spool.HasPending())
	require.ErrorContains(t, router.HandleEvent(context.Background(), routedDNS(node, session, 1)), "retiring")
}

func TestEventRouterKeepsSanitizedIdentityCollisionsIndependent(t *testing.T) {
	dir := privateUpstreamSpoolRoot(t)
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)

	session := "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS("tap/a", session, 1)))
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS("tap_a", session, 1)))
	require.Len(t, router.routes, 2)
	require.NotEqual(t, identityPathPart("tap/a"), identityPathPart("tap_a"))
	require.NoError(t, router.Close(context.Background()))

	recovered, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, recovered.Close(context.Background())) })
	require.Contains(t, recovered.routes, eventRouteKey{nodeID: "tap/a", sessionID: session})
	require.Contains(t, recovered.routes, eventRouteKey{nodeID: "tap_a", sessionID: session})
}

func TestEventRouterFlushPersistsTerminalUnsupportedLoss(t *testing.T) {
	dir := privateUpstreamSpoolRoot(t)
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })

	node := "tap-node"
	session := "30313233343536373839616263646566"
	envelope := events.Envelope{
		Timestamp: time.Unix(1, 0), EventID: events.DeliveryEventID(node, session, 1),
		ProducerSessionID: session, EventSequence: 1, NodeID: node,
	}
	require.NoError(t, router.HandleEvent(context.Background(), events.NewFileContentEvent(envelope)))
	require.NoError(t, router.Flush(context.Background()))

	router.mu.Lock()
	route := router.routes[eventRouteKey{nodeID: node, sessionID: session}]
	router.mu.Unlock()
	require.NotNil(t, route)
	batches, err := route.spool.BatchesAfter(node, session, 0, 2)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.Empty(t, batches[0].GetEvents())
	losses := batches[0].GetStats().GetLosses()
	require.Len(t, losses, 1)
	require.Equal(t, eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT, losses[0].GetKind())
	require.Equal(t, uint64(1), losses[0].GetEventSequenceRanges()[0].GetFirst())
	require.Equal(t, uint64(1), losses[0].GetEventSequenceRanges()[0].GetLast())
}

func TestEventRouterSeparatesLossCounters(t *testing.T) {
	router := &EventRouter{}
	router.recordLoss(eventsv1.LossKind_LOSS_KIND_CAPTURE, 1)
	router.recordLoss(eventsv1.LossKind_LOSS_KIND_ANALYSIS, 2)
	router.recordLoss(eventsv1.LossKind_LOSS_KIND_BUFFER, 3)
	router.recordLoss(eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT, 4)
	router.recordLoss(eventsv1.LossKind_LOSS_KIND_TRANSPORT, 5)

	require.Equal(t, LossSnapshot{Capture: 1, Analysis: 2, Queue: 3, UnsupportedKind: 4, Transport: 5}, router.Losses())
}

func TestEventRouterDrainAndRetireWaitsForAcknowledgment(t *testing.T) {
	dir := privateUpstreamSpoolRoot(t)
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })

	node := "tap-node"
	session := "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS(node, session, 1)))

	drained := make(chan error, 1)
	go func() { drained <- router.DrainAndRetire(context.Background(), node, session) }()
	require.Eventually(t, func() bool {
		router.mu.Lock()
		defer router.mu.Unlock()
		return router.routes[eventRouteKey{nodeID: node, sessionID: session}].retiring
	}, time.Second, time.Millisecond)
	require.ErrorContains(t, router.HandleEvent(context.Background(), routedDNS(node, session, 2)), "retiring")
	select {
	case err := <-drained:
		t.Fatalf("route retired before ACK: %v", err)
	default:
	}

	router.mu.Lock()
	route := router.routes[eventRouteKey{nodeID: node, sessionID: session}]
	router.mu.Unlock()
	require.NoError(t, route.spool.Ack(node, session, 1))
	require.NoError(t, <-drained)
	router.mu.Lock()
	_, exists := router.routes[eventRouteKey{nodeID: node, sessionID: session}]
	router.mu.Unlock()
	require.False(t, exists)
}

func TestEventRouterDrainAndRetireHonorsContext(t *testing.T) {
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: privateUpstreamSpoolRoot(t), Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	node, session := "tap-node", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS(node, session, 1)))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, router.DrainAndRetire(ctx, node, session), context.Canceled)
}

func TestEventRouterDrainAndRetireDeadlinePreservesActiveHandlerAndAllowsRetry(t *testing.T) {
	dir := privateUpstreamSpoolRoot(t)
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	const node, session = "tap-node", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS(node, session, 1)))
	key := eventRouteKey{nodeID: node, sessionID: session}
	route := router.routes[key]
	require.NoError(t, route.spool.Ack(node, session, 1))

	admitted := make(chan struct{})
	release := make(chan struct{})
	route.beforeHandle = func() {
		close(admitted)
		<-release
	}
	handled := make(chan error, 1)
	go func() { handled <- router.HandleEvent(context.Background(), routedDNS(node, session, 2)) }()
	select {
	case <-admitted:
	case <-time.After(time.Second):
		t.Fatal("event was not admitted")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, router.DrainAndRetire(ctx, node, session), context.DeadlineExceeded)
	require.Same(t, route, router.routes[key], "a timed-out retirement must retain ownership of the active route")
	require.False(t, route.spool.Status().Closed, "the spool must remain open while a handler can still publish")

	close(release)
	require.NoError(t, <-handled)
	require.NoError(t, route.spool.Ack(node, session, 2))
	require.NoError(t, router.DrainAndRetire(context.Background(), node, session))
	require.NotContains(t, router.routes, key)
}

func TestEventRouterCloseReleasesSpoolOwnership(t *testing.T) {
	dir := privateUpstreamSpoolRoot(t)
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	node, session := "tap-node", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS(node, session, 1)))
	spoolDir := filepath.Join(dir, identityPathPart(node), identityPathPart(session))

	_, err = eventspool.Open(router.spoolConfig(spoolDir))
	require.Error(t, err, "an active route must retain exclusive spool ownership")
	require.NoError(t, router.Close(context.Background()))

	reopened, err := eventspool.Open(router.spoolConfig(spoolDir))
	require.NoError(t, err)
	require.NoError(t, reopened.Close())
}

func TestEventRouterOversizedThenValidBatchAdvancesThroughAck(t *testing.T) {
	dir := privateUpstreamSpoolRoot(t)
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{
		SpoolDirectory: dir, MaxRecordBytes: 1024, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	node, session := "tap-node", "30313233343536373839616263646566"

	oversized := routedDNS(node, session, 1).(events.DNSEvent)
	oversized.Query = strings.Repeat("x", 2048)
	require.NoError(t, router.HandleEvent(context.Background(), oversized))
	require.Equal(t, uint64(1), router.Losses().Transport)

	valid := routedDNS(node, session, 2)
	require.NoError(t, router.HandleEvent(context.Background(), valid))
	router.mu.Lock()
	route := router.routes[eventRouteKey{nodeID: node, sessionID: session}]
	router.mu.Unlock()
	require.NotNil(t, route)
	batches, err := route.spool.BatchesAfter(node, session, 0, 2)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.Equal(t, uint64(1), batches[0].GetBatchSequence())
	require.Equal(t, uint64(2), batches[0].GetEvents()[0].GetEventSequence())
	require.Equal(t, uint64(1), batches[0].GetStats().GetLosses()[0].GetEventSequenceRanges()[0].GetFirst())

	require.NoError(t, route.spool.Ack(node, session, 1))
	require.False(t, router.HasPendingDurableBatches())
}

func TestEventRouterTransportInvalidThenValidBatchAdvancesThroughAck(t *testing.T) {
	dir := privateUpstreamSpoolRoot(t)
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{
		SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	node, session := "tap-node", "30313233343536373839616263646566"

	invalid := routedDNS(node, session, 1).(events.DNSEvent)
	invalid.Answers = make([]string, protoadapter.MaxCollectionEntries+1)
	require.NoError(t, router.HandleEvent(context.Background(), invalid))
	wantLosses := LossSnapshot{Transport: 1}
	require.Equal(t, wantLosses, router.Losses())

	require.NoError(t, router.HandleEvent(context.Background(), routedDNS(node, session, 2)))
	router.mu.Lock()
	route := router.routes[eventRouteKey{nodeID: node, sessionID: session}]
	router.mu.Unlock()
	require.NotNil(t, route)
	batches, err := route.spool.BatchesAfter(node, session, 0, 2)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	batch := batches[0]
	require.EqualValues(t, 1, batch.GetBatchSequence())
	require.Len(t, batch.GetEvents(), 1)
	require.EqualValues(t, 2, batch.GetEvents()[0].GetEventSequence())
	losses := batch.GetStats().GetLosses()
	require.Len(t, losses, 1)
	loss := losses[0]
	require.Equal(t, eventsv1.LossKind_LOSS_KIND_TRANSPORT, loss.GetKind())
	require.EqualValues(t, 1, loss.GetCount())
	require.Equal(t, node, loss.GetSourceNodeId())
	require.Equal(t, session, loss.GetProducerSessionId())
	require.Len(t, loss.GetEventSequenceRanges(), 1)
	require.EqualValues(t, 1, loss.GetEventSequenceRanges()[0].GetFirst())
	require.EqualValues(t, 1, loss.GetEventSequenceRanges()[0].GetLast())

	require.NoError(t, route.spool.Ack(node, session, 1))
	require.False(t, router.HasPendingDurableBatches())
	require.Equal(t, wantLosses, router.Losses())
}

func TestDrainAndRetireWaitsForAdmittedHandleBeforeFinalFlush(t *testing.T) {
	dir := privateUpstreamSpoolRoot(t)
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, router.Close(context.Background())) })
	node, session := "tap-node", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS(node, session, 1)))
	key := eventRouteKey{nodeID: node, sessionID: session}
	router.mu.Lock()
	route := router.routes[key]
	router.mu.Unlock()
	require.NoError(t, route.spool.Ack(node, session, 1))

	admitted := make(chan struct{})
	release := make(chan struct{})
	route.beforeHandle = func() {
		close(admitted)
		<-release
	}
	handled := make(chan error, 1)
	go func() { handled <- router.HandleEvent(context.Background(), routedDNS(node, session, 2)) }()
	select {
	case <-admitted:
	case <-time.After(time.Second):
		t.Fatal("event was not admitted")
	}
	drained := make(chan error, 1)
	go func() { drained <- router.DrainAndRetire(context.Background(), node, session) }()
	require.Eventually(t, func() bool {
		route.admissionMu.Lock()
		defer route.admissionMu.Unlock()
		return !route.accepting
	}, time.Second, time.Millisecond)
	require.ErrorContains(t, router.HandleEvent(context.Background(), routedDNS(node, session, 3)), "retiring")
	select {
	case err := <-drained:
		t.Fatalf("retirement completed while an admitted handler was active: %v", err)
	default:
	}
	close(release)
	require.NoError(t, <-handled)
	require.Eventually(t, func() bool { return route.spool.Contains(node, session, 2) }, time.Second, time.Millisecond)
	require.NoError(t, route.spool.Ack(node, session, 2))
	require.NoError(t, <-drained)
}

func TestEventRouterCloseWaitsForAdmittedHandleAndReleasesOwnership(t *testing.T) {
	dir := privateUpstreamSpoolRoot(t)
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	node, session := "tap-node", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS(node, session, 1)))
	key := eventRouteKey{nodeID: node, sessionID: session}
	router.mu.Lock()
	route := router.routes[key]
	router.mu.Unlock()

	admitted := make(chan struct{})
	release := make(chan struct{})
	route.beforeHandle = func() {
		close(admitted)
		<-release
	}
	handled := make(chan error, 1)
	go func() { handled <- router.HandleEvent(context.Background(), routedDNS(node, session, 2)) }()
	select {
	case <-admitted:
	case <-time.After(time.Second):
		t.Fatal("event was not admitted")
	}
	closed := make(chan error, 1)
	go func() { closed <- router.Close(context.Background()) }()
	require.Eventually(t, func() bool {
		router.mu.Lock()
		defer router.mu.Unlock()
		return router.closed
	}, time.Second, time.Millisecond)
	select {
	case err := <-closed:
		t.Fatalf("close completed while an admitted handler was active: %v", err)
	default:
	}
	close(release)
	require.NoError(t, <-handled)
	require.NoError(t, <-closed)

	spoolDir := filepath.Join(dir, identityPathPart(node), identityPathPart(session))
	reopened, err := eventspool.Open(router.spoolConfig(spoolDir))
	require.NoError(t, err)
	require.NoError(t, reopened.Close())
}

func TestEventRouterCloseDeadlineDoesNotCloseSpoolUnderActiveHandler(t *testing.T) {
	dir := privateUpstreamSpoolRoot(t)
	manager := boundEventManager(t)
	router, err := NewEventRouter(manager, EventRouterConfig{SpoolDirectory: dir, Policy: eventspool.DropOldest, Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE})
	require.NoError(t, err)
	const node, session = "tap-node", "30313233343536373839616263646566"
	require.NoError(t, router.HandleEvent(context.Background(), routedDNS(node, session, 1)))
	key := eventRouteKey{nodeID: node, sessionID: session}
	route := router.routes[key]

	admitted := make(chan struct{})
	release := make(chan struct{})
	route.beforeHandle = func() {
		close(admitted)
		<-release
	}
	handled := make(chan error, 1)
	go func() { handled <- router.HandleEvent(context.Background(), routedDNS(node, session, 2)) }()
	select {
	case <-admitted:
	case <-time.After(time.Second):
		t.Fatal("event was not admitted")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, router.Close(ctx), context.DeadlineExceeded)
	require.False(t, route.spool.Status().Closed, "a timed-out close must not race an admitted handler")
	_, err = eventspool.Open(router.spoolConfig(filepath.Join(dir, identityPathPart(node), identityPathPart(session))))
	require.Error(t, err, "the timed-out close must retain exclusive spool ownership")

	close(release)
	require.NoError(t, <-handled)
	require.NoError(t, router.Close(context.Background()))
	reopened, err := eventspool.Open(router.spoolConfig(filepath.Join(dir, identityPathPart(node), identityPathPart(session))))
	require.NoError(t, err)
	require.NoError(t, reopened.Close())
}
