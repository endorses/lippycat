package upstream

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/eventloss"
	"github.com/endorses/lippycat/internal/pkg/eventregistration"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processorcount"
	"github.com/endorses/lippycat/internal/pkg/securestore"
)

type EventRouterConfig struct {
	SpoolDirectory    string
	MaxBytes          uint64
	MaxRecordBytes    uint64
	MaxAge            time.Duration
	Policy            eventspool.ExhaustionPolicy
	Profile           eventsv1.IngressProfile
	Destination       eventdest.Binding
	DestinationAccess destinationaccess.Intent
}

type EventRouter struct {
	mu          sync.Mutex
	manager     *Manager
	config      EventRouterConfig
	destination *destinationOwner
	// An explicit enable request belongs only to the block observed when this
	// router was constructed. Reconnecting cannot renew it for a later block.
	enableTarget               *destinationaccess.State
	routes                     map[eventRouteKey]*eventRoute
	ctx                        context.Context
	cancel                     context.CancelFunc
	fallbackForwardingCounters processorcount.ForwardingCountersOwner
	closed                     bool
	routesClosed               bool
	// Drop callbacks never acquire mu or perform spool I/O. In particular,
	// newRoute and a slow durable enqueue cannot block dispatcher admission.
	dropMu       sync.Mutex
	pendingDrops map[eventRouteKey][]eventDropRange
}

type eventDropRange struct {
	first, last uint64
	kind        eventsv1.LossKind
}

type terminalRouteError struct{ error }

func (*terminalRouteError) TerminalSinkError() bool { return true }
func (e *terminalRouteError) Unwrap() error         { return e.error }

func (r *EventRouter) LockDropBoundary()   { r.dropMu.Lock() }
func (r *EventRouter) UnlockDropBoundary() { r.dropMu.Unlock() }
func (r *EventRouter) HandleDroppedEventLocked(event events.Event, _ time.Time) {
	r.recordDroppedEventLocked(event, eventsv1.LossKind_LOSS_KIND_DISPATCH)
}

func (r *EventRouter) recordDroppedEventLocked(event events.Event, kind eventsv1.LossKind) {
	if event == nil || !r.manager.ForwardingEvents() {
		return
	}
	env := event.Envelope()
	if !events.HasValidDeliveryIdentity(env) {
		return
	}
	key := eventRouteKey{env.NodeID, env.ProducerSessionID}
	// The ranges are disjoint across kinds. Preserve the first observed cause
	// for an already recorded identity and compact consecutive drops of one kind.
	ranges := r.pendingDrops[key]
	sequence := env.EventSequence
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i].last >= sequence })
	if i < len(ranges) && ranges[i].first <= sequence {
		return
	}
	joinsEarlier := i > 0 && ranges[i-1].kind == kind && ranges[i-1].last == sequence-1
	joinsLater := i < len(ranges) && ranges[i].kind == kind && sequence != ^uint64(0) && ranges[i].first == sequence+1
	switch {
	case joinsEarlier:
		ranges[i-1].last = sequence
		if joinsLater {
			ranges[i-1].last = ranges[i].last
			ranges = append(ranges[:i], ranges[i+1:]...)
		}
	case joinsLater:
		ranges[i].first = sequence
	default:
		ranges = append(ranges, eventDropRange{})
		copy(ranges[i+1:], ranges[i:])
		ranges[i] = eventDropRange{first: sequence, last: sequence, kind: kind}
	}
	if r.pendingDrops == nil {
		r.pendingDrops = make(map[eventRouteKey][]eventDropRange)
	}
	r.pendingDrops[key] = ranges
	r.recordLoss(kind, 1)
}

func (r *EventRouter) HandleFailedEvent(event events.Event) {
	r.dropMu.Lock()
	defer r.dropMu.Unlock()
	r.recordDroppedEventLocked(event, eventsv1.LossKind_LOSS_KIND_TRANSPORT)
}

// Called under mu, after successful route creation. Ownership remains local
// on creation failure and moves to the sink before any event or final flush.
func (r *EventRouter) adoptDrops(key eventRouteKey, route *eventRoute) {
	r.dropMu.Lock()
	ranges := r.pendingDrops[key]
	delete(r.pendingDrops, key)
	r.dropMu.Unlock()
	if len(ranges) == 0 {
		return
	}
	byKind := make(map[eventsv1.LossKind]*eventsv1.EventLoss, 2)
	losses := make([]*eventsv1.EventLoss, 0, 2)
	for _, lost := range ranges {
		loss := byKind[lost.kind]
		if loss == nil {
			loss = &eventsv1.EventLoss{Kind: lost.kind, SourceNodeId: key.nodeID, ProducerSessionId: key.sessionID}
			byKind[lost.kind] = loss
			losses = append(losses, loss)
		}
		loss.EventSequenceRanges = append(loss.EventSequenceRanges, &eventsv1.SequenceRange{First: lost.first, Last: lost.last})
		loss.Count += lost.last - lost.first + 1
	}
	route.sink.HandleDroppedLosses(losses...)
}

// LossSnapshot contains one coherent event-boundary diagnostic observation.
// Packet-drop saturation is independent and never marks these event counts.
type LossSnapshot struct {
	Capture, Analysis, Queue, UnsupportedKind, Transport uint64
	CountersSaturated                                    bool
}

func (r *EventRouter) Losses() LossSnapshot {
	s := r.forwardingCountersOwner().Snapshot()
	return LossSnapshot{
		Capture: s.CaptureEventLossObservations, Analysis: s.AnalysisEventLossObservations,
		Queue: s.QueueEventLossObservations, UnsupportedKind: s.UnsupportedEventLossObservations,
		Transport:         s.TransportEventLossObservations,
		CountersSaturated: s.CaptureEventLossSaturated || s.AnalysisEventLossSaturated || s.QueueEventLossSaturated || s.UnsupportedEventLossSaturated || s.TransportEventLossSaturated,
	}
}

func (r *EventRouter) forwardingCountersOwner() *processorcount.ForwardingCountersOwner {
	if r.manager != nil {
		return r.manager.forwardingCountersOwner()
	}
	return &r.fallbackForwardingCounters
}

// HasPendingDurableBatches reports whether any producer route still owns
// unacknowledged spool data or exact queue losses awaiting durable retention.
// Packet fallback must not strand either form of pending work.
func (r *EventRouter) HasPendingDurableBatches() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dropMu.Lock()
	hasDrops := len(r.pendingDrops) != 0
	r.dropMu.Unlock()
	if hasDrops {
		return true
	}
	for _, route := range r.routes {
		if route.spool.HasPending() {
			return true
		}
	}
	return false
}

func (r *EventRouter) recordLoss(kind eventsv1.LossKind, count uint64) {
	r.forwardingCountersOwner().RecordEventLoss(kind, count)
}

type eventRouteKey struct {
	nodeID    string
	sessionID string
}

type eventRoute struct {
	sink     *eventforwarding.Sink
	spool    *eventspool.Spool
	cancel   context.CancelFunc
	done     chan struct{}
	drained  chan struct{}
	retiring bool

	admissionMu  sync.Mutex
	accepting    bool
	active       int
	terminalErr  error
	beforeHandle func()
}

func (r *eventRoute) beginHandle() bool {
	r.admissionMu.Lock()
	defer r.admissionMu.Unlock()
	if !r.accepting {
		return false
	}
	r.active++
	return true
}

func (r *eventRoute) endHandle() {
	r.admissionMu.Lock()
	r.active--
	if r.active == 0 {
		if r.retiring {
			close(r.drained)
		}
	}
	r.admissionMu.Unlock()
}

func (r *eventRoute) stopAdmission() {
	r.admissionMu.Lock()
	r.stopAdmissionLocked()
	r.admissionMu.Unlock()
}

func (r *eventRoute) stopAdmissionLocked() {
	if !r.retiring {
		r.accepting = false
		r.retiring = true
		if r.active == 0 {
			close(r.drained)
		}
	}
}

func (r *eventRoute) fail(err error) {
	r.admissionMu.Lock()
	if r.terminalErr == nil {
		r.terminalErr = err
	}
	r.stopAdmissionLocked()
	r.admissionMu.Unlock()
	r.cancel()
}

func (r *eventRoute) failure() error {
	r.admissionMu.Lock()
	defer r.admissionMu.Unlock()
	return r.terminalErr
}

func (r *eventRoute) waitForHandlers(ctx context.Context) error {
	select {
	case <-r.drained:
		return nil
	default:
	}
	select {
	case <-r.drained:
		return nil
	case <-ctx.Done():
		select {
		case <-r.drained:
			return nil
		default:
			return ctx.Err()
		}
	}
}

func waitForRoute(ctx context.Context, done <-chan struct{}) error {
	select {
	case <-done:
		return nil
	default:
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		select {
		case <-done:
			return nil
		default:
			return ctx.Err()
		}
	}
}

func NewEventRouter(manager *Manager, config EventRouterConfig) (*EventRouter, error) {
	if manager == nil || config.SpoolDirectory == "" {
		return nil, fmt.Errorf("new upstream event router: manager and spool directory are required")
	}
	if err := manager.validateConfiguredTransport(); err != nil {
		return nil, err
	}
	if config.Destination == (eventdest.Binding{}) {
		config.Destination = manager.config.EventDestination
	}
	if config.Destination != manager.config.EventDestination {
		return nil, fmt.Errorf("upstream event router destination differs from its transport")
	}
	if err := config.DestinationAccess.Validate(); err != nil {
		return nil, fmt.Errorf("upstream event destination access: %w", err)
	}
	if config.DestinationAccess.Explicit && config.Destination == (eventdest.Binding{}) {
		return nil, fmt.Errorf("upstream event destination access requires an authenticated destination binding")
	}
	blockRequested := config.DestinationAccess.Explicit && config.DestinationAccess.EffectiveMode() == destinationaccess.Blocked
	if config.Profile == eventsv1.IngressProfile_INGRESS_PROFILE_UNSPECIFIED {
		config.Profile = eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE
	}
	if config.Profile != eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE && config.Profile != eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY {
		return nil, fmt.Errorf("unsupported upstream event ingress profile")
	}
	if config.Profile == eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE && config.Destination == (eventdest.Binding{}) {
		return nil, fmt.Errorf("reliable upstream events require an explicit destination and authority binding")
	}
	if config.MaxAge < 0 || config.MaxRecordBytes > eventspool.MaxRecordPayloadBytes ||
		config.Policy != "" && config.Policy != eventspool.DropOldest && config.Policy != eventspool.DropNew {
		return nil, fmt.Errorf("invalid upstream event spool retention configuration")
	}
	// Reject incompatible historical custody before even provisioning a root
	// ownership sidecar. This read-only check is repeated after taking ownership.
	inspection := &EventRouter{manager: manager, config: config}
	if _, err := inspection.preflightExisting(); err != nil {
		return nil, err
	}
	owner, err := prepareDestinationOwner(config.SpoolDirectory, config.Destination)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &EventRouter{manager: manager, config: config, destination: owner, routes: make(map[eventRouteKey]*eventRoute), ctx: ctx, cancel: cancel}
	// Inspect every legacy child before establishing root authority or starting
	// any sender. Child access decisions cannot be bypassed by a new session.
	inherited, err := r.preflightExisting()
	if err == nil {
		if blockRequested {
			reason := destinationaccess.ReasonOperatorBlock
			inherited = &reason
		}
		if !owner.Initialized() {
			err = owner.Initialize(inherited)
		} else if inherited != nil && (blockRequested || owner.Status().DestinationAccess.Mode != destinationaccess.Blocked) {
			err = owner.BlockDestination(*inherited)
		}
	}
	if err != nil {
		cancel()
		return nil, errors.Join(err, owner.Close())
	}
	if config.DestinationAccess.Explicit && config.DestinationAccess.EffectiveMode() == destinationaccess.Enabled {
		status := owner.Status()
		if status.DestinationAccess.Mode == destinationaccess.Blocked && !status.DestinationAccessPending {
			target := status.DestinationAccess
			r.enableTarget = &target
		}
	}
	// A connected manager can authenticate the first recovered route before
	// later children have been registered. Publish the complete route set before
	// any accepted callback can inspect or enable those children.
	r.mu.Lock()
	loadErr := r.loadExisting()
	r.mu.Unlock()
	if loadErr != nil {
		cancel()
		return nil, errors.Join(loadErr, r.closeRoutes(context.Background()))
	}
	return r, nil
}

// preflightExisting holds root ownership and reads children without recovery
// writes. The configured binding must be proved before initial root publication.
func (r *EventRouter) preflightExisting() (*destinationaccess.Reason, error) {
	nodes, err := os.ReadDir(r.config.SpoolDirectory)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect upstream event spool root: %w", err)
	}
	var inherited *destinationaccess.Reason
	for _, node := range nodes {
		if node.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("upstream event spool root contains a symlink")
		}
		if !node.IsDir() || node.Name() == destinationAccessGuardDirectory {
			continue
		}
		sessions, err := os.ReadDir(filepath.Join(r.config.SpoolDirectory, node.Name()))
		if err != nil {
			return nil, err
		}
		for _, session := range sessions {
			if !session.IsDir() {
				return nil, fmt.Errorf("upstream event spool session must be a real directory")
			}
			access, _, err := eventspool.PreflightDestination(r.spoolConfig(filepath.Join(r.config.SpoolDirectory, node.Name(), session.Name())))
			if err != nil {
				return nil, fmt.Errorf("inspect upstream event producer: %w", err)
			}
			if inherited == nil && access.Mode == destinationaccess.Blocked {
				reason := access.Reason
				inherited = &reason
			}
		}
	}
	return inherited, nil
}

func (r *EventRouter) loadExisting() error {
	if err := r.manager.validateTransport(); err != nil {
		return err
	}
	nodes, err := os.ReadDir(r.config.SpoolDirectory)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read upstream event spool: %w", err)
	}
	for _, node := range nodes {
		if node.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("upstream event spool root contains a symlink")
		}
		if !node.IsDir() || node.Name() == destinationAccessGuardDirectory {
			continue
		}
		sessions, err := os.ReadDir(filepath.Join(r.config.SpoolDirectory, node.Name()))
		if err != nil {
			return err
		}
		for _, sessionDir := range sessions {
			if !sessionDir.IsDir() {
				return fmt.Errorf("upstream event spool session must be a real directory")
			}
			dir := filepath.Join(r.config.SpoolDirectory, node.Name(), sessionDir.Name())
			if err := r.manager.validateTransport(); err != nil {
				return err
			}
			spool, err := eventspool.Open(r.spoolConfig(dir))
			if err != nil {
				return err
			}
			source, session, _, lastBatch, err := spool.RecoveryState()
			if err != nil {
				return errors.Join(err, spool.Close())
			}
			if session == "" {
				if err := spool.Close(); err != nil {
					return err
				}
				continue
			}
			key := eventRouteKey{nodeID: source, sessionID: session}
			if _, exists := r.routes[key]; exists {
				return errors.Join(fmt.Errorf("duplicate upstream event spool for producer %q session %q", source, session), spool.Close())
			}
			route, err := r.routeFromSpool(source, session, lastBatch, spool)
			if err != nil {
				return err
			}
			r.routes[key] = route
		}
	}
	return nil
}

func (r *EventRouter) HandleEvent(ctx context.Context, event events.Event) error {
	r.manager.eventProfileMu.RLock()
	defer r.manager.eventProfileMu.RUnlock()
	if err := r.manager.validateTransport(); err != nil {
		return err
	}
	if !r.manager.ForwardingEvents() {
		return nil
	}
	if event == nil {
		return fmt.Errorf("route upstream event: nil event")
	}
	env := event.Envelope()
	if env.NodeID == "" || env.ProducerSessionID == "" || env.EventSequence == 0 {
		return fmt.Errorf("route upstream event: delivery identity is required")
	}
	key := eventRouteKey{nodeID: env.NodeID, sessionID: env.ProducerSessionID}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return fmt.Errorf("route upstream event: router is closed")
	}
	route := r.routes[key]
	if route == nil {
		var err error
		route, err = r.newRoute(env.NodeID, env.ProducerSessionID)
		if err != nil {
			r.mu.Unlock()
			r.HandleFailedEvent(event)
			return &terminalRouteError{err}
		}
		r.routes[key] = route
	}
	if !route.beginHandle() {
		r.mu.Unlock()
		if err := route.failure(); err != nil {
			r.HandleFailedEvent(event)
			return &terminalRouteError{err}
		}
		return fmt.Errorf("route upstream event: producer session is retiring")
	}
	r.adoptDrops(key, route)
	r.mu.Unlock()
	defer route.endHandle()
	if err := route.sink.SetAcceptedKinds(r.manager.eventKinds()); err != nil {
		return err
	}
	if route.beforeHandle != nil {
		route.beforeHandle()
	}
	return route.sink.HandleEvent(ctx, event)
}

func (r *EventRouter) newRoute(nodeID, sessionID string) (*eventRoute, error) {
	if err := r.manager.validateTransport(); err != nil {
		return nil, err
	}
	if err := r.destination.CheckOwnership(); err != nil {
		return nil, err
	}
	dir := filepath.Join(r.config.SpoolDirectory, identityPathPart(nodeID), identityPathPart(sessionID))
	if err := securestore.EnsureDir(dir); err != nil {
		return nil, fmt.Errorf("provision upstream event producer directory: %w", err)
	}
	if err := r.destination.CheckOwnership(); err != nil {
		return nil, err
	}
	spool, err := eventspool.Open(r.spoolConfig(dir))
	if err != nil {
		return nil, err
	}
	source, session, _, lastBatch, err := spool.RecoveryState()
	if err != nil {
		return nil, errors.Join(err, spool.Close())
	}
	if session != "" && (source != nodeID || session != sessionID) {
		return nil, errors.Join(fmt.Errorf("upstream event spool identity mismatch"), spool.Close())
	}
	return r.routeFromSpool(nodeID, sessionID, lastBatch, spool)
}

func (r *EventRouter) routeFromSpool(nodeID, sessionID string, lastBatch uint64, spool *eventspool.Spool) (*eventRoute, error) {
	if err := r.destination.CheckOwnership(); err != nil {
		return nil, errors.Join(err, spool.Close())
	}
	if err := spool.BindSessionPolicy(r.sessionPolicy(nodeID, sessionID)); err != nil {
		return nil, errors.Join(fmt.Errorf("bind upstream event route session policy: %w", err), spool.Close())
	}
	client, err := eventforwarding.New(eventforwarding.Config{SourceNodeID: nodeID, ProducerSessionID: sessionID, EventAPIMajor: 1, SemanticProfileRevision: 1, EventKinds: r.manager.eventKinds(), Profile: r.config.Profile, RelayNodeID: r.manager.config.ProcessorID, OnLoss: r.recordLoss, Destination: r.config.Destination, SharedDestinationAccess: r.destination}, spool)
	if err != nil {
		return nil, errors.Join(err, spool.Close())
	}
	firstBatch := lastBatch + 1
	accepting := true
	if lastBatch == ^uint64(0) {
		// Keep the final committed batch drainable after restart, but never wrap
		// admission back to batch one for the exhausted producer session.
		firstBatch = lastBatch
		accepting = false
	}
	sink, err := eventforwarding.NewSink(client, firstBatch, 1)
	if err != nil {
		return nil, errors.Join(err, spool.Close())
	}
	routeCtx, cancel := context.WithCancel(r.ctx)
	done := make(chan struct{})
	route := &eventRoute{sink: sink, spool: spool, cancel: cancel, done: done, drained: make(chan struct{}), accepting: accepting}
	go func() {
		defer close(done)
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		maintenanceDone := make(chan struct{})
		go func() {
			defer close(maintenanceDone)
			r.maintainBlockedRoute(routeCtx, route, ticker.C)
		}()
		r.serve(routeCtx, client)
		cancel()
		<-maintenanceDone
	}()
	return route, nil
}

// maintainBlockedRoute is joined into route.done, including when authentication
// never reaches Open or no upstream generation is available. It never sends.
func (r *EventRouter) maintainBlockedRoute(ctx context.Context, route *eventRoute, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case _, open := <-ticks:
			if !open {
				return
			}
		}
		if ctx.Err() != nil {
			return
		}
		if err := r.maintainBlockedSpool(route.spool); err != nil {
			if retentionCleanupOnly(err) {
				logger.Warn("Upstream blocked event retention cleanup pending", "error", err)
				continue
			}
			logger.Error("Upstream blocked event retention stopped", "error", err)
			route.fail(err)
			return
		}
	}
}

func retentionCleanupOnly(err error) bool {
	if err == nil || errors.Is(err, eventspool.ErrDurabilityUncertain) || errors.Is(err, eventspool.ErrCheckpointRequired) || securestore.OutcomeOf(err) == securestore.Uncertain {
		return false
	}
	if _, ok := err.(*eventspool.CleanupError); ok {
		return true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		children := joined.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !retentionCleanupOnly(child) {
				return false
			}
		}
		return true
	}
	if wrapped, ok := err.(interface{ Unwrap() error }); ok {
		return retentionCleanupOnly(wrapped.Unwrap())
	}
	return false
}

func (r *EventRouter) maintainBlockedSpool(spool *eventspool.Spool) error {
	parent, child := r.destination.Status(), spool.Status()
	for _, status := range []eventspool.Status{parent, child} {
		if status.Closed {
			return eventspool.ErrClosed
		}
		if status.DurabilityUncertain {
			return eventspool.ErrDurabilityUncertain
		}
		if status.CheckpointRequired {
			return eventspool.ErrCheckpointRequired
		}
	}
	if parent.DestinationAccess.Mode != destinationaccess.Blocked && !parent.DestinationAccessPending && child.DestinationAccess.Mode != destinationaccess.Blocked && !child.DestinationAccessPending {
		return nil
	}
	return r.destination.WithCustodyMutation(spool.MaintainRetention)
}

func (r *EventRouter) sessionPolicy(nodeID, sessionID string) eventspool.SessionPolicy {
	deliveryProfile := "reliable"
	if r.config.Profile == eventsv1.IngressProfile_INGRESS_PROFILE_MEMORY_ONLY {
		deliveryProfile = "memory_only"
	}
	policy := eventspool.SessionPolicy{
		Version: 1, SourceNodeID: nodeID, ProducerSessionID: sessionID,
		DeliveryProfile: deliveryProfile, IncludeHTTPHeaders: false, SemanticRevision: 1,
	}
	if r.config.Destination != (eventdest.Binding{}) {
		policy.Version = 2
		policy.DestinationID = r.config.Destination.DestinationID
		policy.AuthoritySPKIFingerprint = r.config.Destination.AuthoritySPKIFingerprint
	}
	return policy
}

func (r *EventRouter) spoolConfig(directory string) eventspool.Config {
	return eventspool.Config{Directory: directory, MaxBytes: r.config.MaxBytes, MaxRecordBytes: r.config.MaxRecordBytes, MaxAge: r.config.MaxAge, Policy: r.config.Policy, DestinationID: r.config.Destination.DestinationID, AuthoritySPKIFingerprint: r.config.Destination.AuthoritySPKIFingerprint}
}

func (r *EventRouter) serve(ctx context.Context, client *eventforwarding.Client) {
	for ctx.Err() == nil {
		delay := 100 * time.Millisecond
		service, generation, kinds := r.manager.beginEventAttempt()
		if generation != nil {
			r.serveEventAttempt(ctx, client, service, generation, kinds)
			delay = 250 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (r *EventRouter) serveEventAttempt(ctx context.Context, client *eventforwarding.Client, service eventsv1.EventServiceClient, generation *connection, kinds []eventsv1.EventKind) {
	defer generation.wg.Done()
	if err := r.manager.validateTransport(); err != nil {
		logger.Warn("Upstream event stream rejected", "error", err)
		r.manager.disconnectGeneration(generation)
		return
	}
	attemptCtx, cancelAttempt := context.WithCancel(ctx)
	stopGeneration := context.AfterFunc(generation.ctx, cancelAttempt)
	defer stopGeneration()
	defer cancelAttempt()
	// This observation precedes authentication of the candidate stream. The
	// constructor target additionally fences later blocks across reconnects.
	expectedAccess := r.destination.Status().DestinationAccess
	if r.config.Destination != (eventdest.Binding{}) {
		var err error
		attemptCtx, err = eventdest.WithBinding(attemptCtx, r.config.Destination)
		if err != nil {
			logger.Warn("Upstream event destination binding rejected", "error", err)
			r.manager.disconnectGeneration(generation)
			return
		}
	}
	attemptCtx = eventregistration.WithGeneration(attemptCtx, generation.eventStreamGeneration)
	stream, err := service.StreamEvents(attemptCtx)
	if err == nil {
		var reporter eventforwarding.LossReporter
		if len(generation.lossReportGeneration) == eventloss.GenerationBytes {
			reporter = eventloss.Reporter(generation.lossReportClient, r.manager.config.ProcessorID, generation.lossReportGeneration, uint32(r.config.Profile))
		}
		err = client.ServeNegotiatedWithLossReporter(attemptCtx, stream, cancelAttempt, kinds, func() error {
			return r.enableAfterAcceptedOpen(attemptCtx, generation, expectedAccess)
		}, reporter)
	}
	err = r.persistAuthenticatedRejection(ctx, generation, err)
	if err != nil && ctx.Err() == nil && generation.ctx.Err() == nil {
		logger.Warn("Upstream event route disconnected", "error", err)
		r.manager.disconnectGeneration(generation)
	}
}

func (r *EventRouter) Flush(ctx context.Context) error {
	r.mu.Lock()
	if r.routesClosed {
		r.mu.Unlock()
		return fmt.Errorf("flush upstream event router: router is closed")
	}
	// A session may have only dropped events and therefore no open route yet.
	r.dropMu.Lock()
	keys := make([]eventRouteKey, 0, len(r.pendingDrops))
	for key := range r.pendingDrops {
		keys = append(keys, key)
	}
	r.dropMu.Unlock()
	var errs []error
	for _, key := range keys {
		route := r.routes[key]
		if route == nil {
			var err error
			route, err = r.newRoute(key.nodeID, key.sessionID)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			r.routes[key] = route
		}
		r.adoptDrops(key, route)
	}
	routes := make([]*eventRoute, 0, len(r.routes))
	for _, route := range r.routes {
		routes = append(routes, route)
	}
	r.mu.Unlock()

	for _, route := range routes {
		if err := route.sink.Flush(ctx); err != nil {
			errs = append(errs, err)
		}
		if err := route.failure(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// DrainAndRetire flushes terminal loss reports, waits until the upstream has
// cumulatively acknowledged every durable batch, and removes the fixed-session
// route. Once retirement starts, the old session rejects new events.
func (r *EventRouter) DrainAndRetire(ctx context.Context, nodeID, sessionID string) error {
	key := eventRouteKey{nodeID: nodeID, sessionID: sessionID}
	r.mu.Lock()
	route := r.routes[key]
	if route == nil {
		r.dropMu.Lock()
		hasDrops := r.pendingDrops[key] != nil
		r.dropMu.Unlock()
		if !hasDrops {
			r.mu.Unlock()
			return nil
		}
		var err error
		route, err = r.newRoute(nodeID, sessionID)
		if err != nil {
			r.mu.Unlock()
			return err
		}
		r.routes[key] = route
	}
	route.stopAdmission()
	r.adoptDrops(key, route)
	r.mu.Unlock()
	if err := route.waitForHandlers(ctx); err != nil {
		return fmt.Errorf("wait for retiring upstream event handlers: %w", err)
	}
	r.mu.Lock()
	r.adoptDrops(key, route)
	r.mu.Unlock()
	flushErr := route.sink.Flush(ctx)
	if err := errors.Join(flushErr, route.failure()); err != nil {
		return fmt.Errorf("flush retiring upstream event route: %w", err)
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for route.spool.HasPending() {
		if err := route.failure(); err != nil {
			return fmt.Errorf("drain retiring upstream event route: %w", err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("drain retiring upstream event route: %w", ctx.Err())
		case <-ticker.C:
		}
	}
	route.cancel()
	if err := waitForRoute(ctx, route.done); err != nil {
		return fmt.Errorf("stop retiring upstream event route: %w", err)
	}
	if err := route.failure(); err != nil {
		return fmt.Errorf("retire upstream event route: %w", err)
	}
	closeErr := route.spool.Close()
	r.mu.Lock()
	if r.routes[key] == route {
		delete(r.routes, key)
	}
	r.mu.Unlock()
	return closeErr
}

func (r *EventRouter) Close(ctx context.Context) error {
	r.mu.Lock()
	if r.routesClosed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	routes := make([]*eventRoute, 0, len(r.routes))
	for _, route := range r.routes {
		route.stopAdmission()
		routes = append(routes, route)
	}
	r.mu.Unlock()
	for _, route := range routes {
		if err := route.waitForHandlers(ctx); err != nil {
			r.cancel()
			return fmt.Errorf("wait for upstream event handlers: %w", err)
		}
	}
	flushErr := r.Flush(ctx)
	r.cancel()
	return errors.Join(flushErr, r.closeRoutes(ctx))
}

func (r *EventRouter) closeRoutes(ctx context.Context) error {
	r.mu.Lock()
	r.closed = true
	routes := make([]*eventRoute, 0, len(r.routes))
	for _, route := range r.routes {
		route.stopAdmission()
		routes = append(routes, route)
	}
	r.mu.Unlock()
	for _, route := range routes {
		if err := route.waitForHandlers(ctx); err != nil {
			return fmt.Errorf("wait for upstream event handlers: %w", err)
		}
		route.cancel()
	}
	var errs []error
	for _, route := range routes {
		if err := waitForRoute(ctx, route.done); err != nil {
			return errors.Join(errors.Join(errs...), fmt.Errorf("stop upstream event route: %w", err))
		}
		if err := route.spool.Close(); err != nil {
			errs = append(errs, err)
		}
		if err := route.failure(); err != nil {
			errs = append(errs, err)
		}
		r.mu.Lock()
		for key, registered := range r.routes {
			if registered == route {
				delete(r.routes, key)
				break
			}
		}
		r.mu.Unlock()
	}
	r.mu.Lock()
	r.routesClosed = len(r.routes) == 0
	var ownerErr error
	if r.routesClosed && r.destination != nil {
		ownerErr = r.destination.Close()
	}
	r.mu.Unlock()
	return errors.Join(errors.Join(errs...), ownerErr)
}

// BlockDestination retains every child producer's custody. The root gate also
// covers sessions that are created after the block or restored on restart.
func (r *EventRouter) BlockDestination(reason destinationaccess.Reason) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return eventspool.ErrClosed
	}
	return r.destination.BlockDestination(reason)
}

func (r *EventRouter) DestinationAccessStatus() eventspool.Status { return r.destination.Status() }

// EnableDestinationAfterAuthentication requires explicit caller intent and
// current authentication to this binding. Clear local legacy child blocks while
// the parent gate remains closed, then compare and commit the parent last.
func (r *EventRouter) EnableDestinationAfterAuthentication(binding eventdest.Binding, expected destinationaccess.State) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.enableDestinationAfterAuthentication(binding, expected)
}

// enableDestinationAfterAuthentication is called with mu held.
func (r *EventRouter) enableDestinationAfterAuthentication(binding eventdest.Binding, expected destinationaccess.State) error {
	if r.closed {
		return eventspool.ErrClosed
	}
	if binding != r.config.Destination {
		return eventspool.ErrDestinationBinding
	}
	status := r.destination.Status()
	if status.Closed {
		return eventspool.ErrClosed
	}
	if status.DurabilityUncertain {
		return eventspool.ErrDurabilityUncertain
	}
	if status.CheckpointRequired {
		return eventspool.ErrCheckpointRequired
	}
	if status.DestinationAccessPending || status.DestinationAccess != expected || expected.Mode != destinationaccess.Blocked {
		return destinationaccess.ErrStateChanged
	}
	if err := r.destination.WithCustodyMutation(func() error {
		for _, route := range r.routes {
			child := route.spool.Status()
			if child.DestinationAccess.Mode != destinationaccess.Blocked && !child.DestinationAccessPending {
				continue
			}
			policy, ok := route.spool.SessionPolicy()
			if !ok {
				return eventspool.ErrDestinationBinding
			}
			if err := route.spool.EnableDestinationAfterAuthentication(policy, child.DestinationAccess); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return r.destination.EnableDestinationAfterAuthentication(binding, expected)
}

// enableAfterAcceptedOpen is invoked only by the forwarding client's callback
// after it verifies this stream's TLS peer, receiver binding and accepted Open.
func (r *EventRouter) enableAfterAcceptedOpen(ctx context.Context, generation *connection, expected destinationaccess.State) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.manager.mu.Lock()
	defer r.manager.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if r.closed || generation == nil || r.manager.generation != generation || generation.ctx.Err() != nil || !generation.accepting.Load() {
		return context.Canceled
	}
	if r.enableTarget == nil || *r.enableTarget != expected {
		return nil
	}
	err := r.enableDestinationAfterAuthentication(r.config.Destination, expected)
	if errors.Is(err, destinationaccess.ErrStateChanged) {
		// Another route may have enabled the same block, or a newer block may
		// have superseded this request. Neither invalidates the healthy peer.
		return nil
	}
	return err
}

func (r *EventRouter) persistAuthenticatedRejection(ctx context.Context, generation *connection, streamErr error) error {
	reason, authenticated := eventforwarding.AuthenticatedRejectionReason(streamErr)
	if !authenticated {
		return streamErr
	}
	r.mu.Lock()
	r.manager.mu.Lock()
	if r.closed || ctx.Err() != nil || generation == nil || r.manager.generation != generation || generation.ctx.Err() != nil || !generation.accepting.Load() {
		r.manager.mu.Unlock()
		r.mu.Unlock()
		return streamErr
	}
	// Retire every stream as soon as this peer's rejection is proved. Keep
	// generation publication fenced until the durable block attempt completes.
	generation.enqueueMu.Lock()
	generation.accepting.Store(false)
	generation.enqueueMu.Unlock()
	generation.cancel()
	blockErr := r.destination.BlockDestination(reason)
	r.manager.mu.Unlock()
	r.mu.Unlock()
	r.manager.disconnectGeneration(generation)
	return errors.Join(streamErr, blockErr)
}

func identityPathPart(value string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(value)))
}

var _ events.Sink = (*EventRouter)(nil)
