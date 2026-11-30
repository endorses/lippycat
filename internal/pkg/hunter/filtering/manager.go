//go:build hunter || all

package filtering

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/constants"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/filterregistration"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"google.golang.org/protobuf/proto"
)

// CaptureRestarter is an interface for restarting capture with new filters
type CaptureRestarter interface {
	Restart(filters []*management.Filter) error
	ApplyInitialFilters(filters []*management.Filter) error
}

// DisconnectMarker is an interface for marking connection as disconnected
type DisconnectMarker interface {
	MarkDisconnected()
}

// ApplicationFilterUpdater is an interface for hot-reloading application-level filters
type ApplicationFilterUpdater interface {
	UpdateFilters(filters []*management.Filter)
}

type PolicyChangeCoordinator interface {
	ApplyPolicyChange(func() error) error
}

// initialPolicyCoordinator distinguishes exclusive startup queue ownership from
// an existing consumer that must drain before its producer boundary is held.
type initialPolicyCoordinator interface {
	ApplyInitialPolicyChange(noConsumer func() error, consumerDrained func() error) error
}

// applicationPolicyCoordinator distinguishes a matcher-only publication from
// a capture change. The coordinator chooses one installation callback according
// to its producer mode and preserves any generation-bound replay handoff.
type applicationPolicyCoordinator interface {
	ApplyApplicationPolicyChange(hotReload func() error, restartCapture func() error, startReplay func() error) error
}

// Manager handles filter subscription and updates from processor
type Manager struct {
	hunterID     string
	sharedPolicy *sharedPolicyConsumer
	// Serialize state changes through capture/application publication.
	applyMu              sync.Mutex
	mu                   sync.RWMutex
	filters              []*management.Filter // Detached effective policy.
	desiredFilters       []*management.Filter // Complete ordinary desired policy.
	supportedTypes       map[string]bool
	httpSelectionEnabled bool

	// Dependencies
	captureRestarter  CaptureRestarter
	disconnectMarker  DisconnectMarker
	appFilterUpdater  ApplicationFilterUpdater // Optional: for hot-reload of app-level filters
	policyCoordinator PolicyChangeCoordinator
	initialApplied    bool
	pendingInitial    []*management.Filter
	hasPendingInitial bool
	filterValidator   func([]*management.Filter) error
	// Installation requiring recovery cannot authorize packets, including an
	// ordinary publication or durably accepted but not yet installed signed policy.
	publicationPending atomic.Bool
}

// SetHTTPSelectionEnabled gates HTTP policy projection for a concrete completed
// stream selector. Generic capability queries remain unchanged. Disable refuses
// installed or pending HTTP policy rather than silently discarding it.
func (m *Manager) SetHTTPSelectionEnabled(enabled bool) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	previous := m.httpSelectionEnabled
	m.httpSelectionEnabled = enabled
	m.mu.RLock()
	desired, pending := cloneFilters(m.desiredFilters), cloneFilters(m.pendingInitial)
	hasPending := m.hasPendingInitial
	m.mu.RUnlock()
	if _, _, err := m.candidateWithCapabilities(desired, m.supportedTypes); err != nil {
		m.httpSelectionEnabled = previous
		return err
	}
	if hasPending {
		if _, _, err := m.candidateWithCapabilities(pending, m.supportedTypes); err != nil {
			m.httpSelectionEnabled = previous
			return err
		}
	}
	return nil
}

// SetSupportedFilterTypes installs the startup-only advertised producer catalog.
// A nil catalog leaves concrete matcher capability as the restriction. An explicit
// empty catalog allows no active selectors. Installed/pending policy is revalidated
// before the catalog can change; call before capture/registration starts.
func (m *Manager) SetSupportedFilterTypes(kinds []string) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	var supported map[string]bool
	if kinds != nil {
		supported = make(map[string]bool, len(kinds))
		for _, kind := range kinds {
			supported[kind] = true
		}
	}
	m.mu.RLock()
	desired := cloneFilters(m.desiredFilters)
	pending := cloneFilters(m.pendingInitial)
	hasPending := m.hasPendingInitial
	m.mu.RUnlock()
	if _, _, err := m.candidateWithCapabilities(desired, supported); err != nil {
		return err
	}
	if hasPending {
		if _, _, err := m.candidateWithCapabilities(pending, supported); err != nil {
			return err
		}
	}
	m.supportedTypes = supported
	if m.sharedPolicy != nil {
		m.sharedPolicy.supported = nil
		if kinds != nil {
			m.sharedPolicy.supported = make(map[string]bool, len(kinds))
			for _, kind := range kinds {
				m.sharedPolicy.supported[kind] = true
			}
		}
	}
	return nil
}

func (m *Manager) candidate(raw []*management.Filter) ([]*management.Filter, []*management.Filter, error) {
	return m.candidateWithCapabilities(raw, m.supportedTypes)
}

func (m *Manager) candidateWithCapabilities(raw []*management.Filter, supported map[string]bool) ([]*management.Filter, []*management.Filter, error) {
	desired, err := sharedfilter.DeduplicateFilterDefinitions(raw)
	if err != nil {
		return nil, nil, err
	}
	m.mu.RLock()
	updater := m.appFilterUpdater
	m.mu.RUnlock()
	effective, err := sharedfilter.ProjectCapturePolicy(desired, sharedfilter.CapturePolicyOptions{
		SourceID: m.hunterID,
		Supports: func(kind management.FilterType) bool {
			if !sharedfilter.SupportsCaptureFilterType(kind) && !(m.httpSelectionEnabled && (kind == management.FilterType_FILTER_HTTP_HOST || kind == management.FilterType_FILTER_HTTP_URL)) {
				return false
			}
			if supported != nil && !supported[sharedfilter.FilterTypeToString(kind)] {
				return false
			}
			if supports, ok := updater.(interface {
				SupportsFilterType(management.FilterType) bool
			}); ok {
				return supports.SupportsFilterType(kind)
			}
			return true
		},
	})
	if err != nil {
		return nil, nil, err
	}
	if m.filterValidator != nil {
		if err := m.filterValidator(effective); err != nil {
			return nil, nil, err
		}
	}
	// Compile the actual configured/composed capture expression before even
	// staging a candidate or entering a producer/application boundary. The
	// capture owner supplies its confirmed link types without changing capture.
	if validator, ok := m.captureRestarter.(interface {
		ValidateCaptureFilters([]*management.Filter) error
	}); ok {
		if err := validator.ValidateCaptureFilters(cloneFilters(effective)); err != nil {
			return nil, nil, fmt.Errorf("prepare capture policy: %w", err)
		}
	}
	return desired, effective, nil
}

func updateApplication(updater ApplicationFilterUpdater, filters []*management.Filter) error {
	if updater == nil {
		return nil
	}
	if checked, ok := updater.(interface {
		UpdateFiltersChecked([]*management.Filter) error
	}); ok {
		return checked.UpdateFiltersChecked(cloneFilters(filters))
	}
	updater.UpdateFilters(cloneFilters(filters))
	return nil
}

func validateApplication(updater ApplicationFilterUpdater, filters []*management.Filter) error {
	if validator, ok := updater.(interface {
		ValidateFiltersChecked([]*management.Filter) error
	}); ok {
		return validator.ValidateFiltersChecked(cloneFilters(filters))
	}
	return nil
}

// SetFilterValidator installs a startup-only source-policy constraint.
func (m *Manager) SetFilterValidator(validate func([]*management.Filter) error) {
	m.filterValidator = validate
}

func (m *Manager) SetPolicyChangeCoordinator(coordinator PolicyChangeCoordinator) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policyCoordinator = coordinator
}

// New creates a new filter manager
func New(hunterID string, captureRestarter CaptureRestarter, disconnectMarker DisconnectMarker) *Manager {
	return &Manager{
		hunterID:         hunterID,
		filters:          make([]*management.Filter, 0),
		captureRestarter: captureRestarter,
		disconnectMarker: disconnectMarker,
	}
}

// SetApplicationFilterUpdater sets the application filter updater for hot-reload support
// This is optional - if not set, all filter updates will trigger capture restart
func (m *Manager) SetApplicationFilterUpdater(updater ApplicationFilterUpdater) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	m.mu.Lock()
	m.appFilterUpdater = updater
	filters := cloneFilters(m.filters)
	applied := m.initialApplied
	m.mu.Unlock()
	// Cached policy may precede Start's matcher; publish the verified snapshot.
	if applied && updater != nil {
		prepared, err := prepareApplication(updater, filters)
		if err == nil {
			err = errors.Join(prepared.Commit(), prepared.Close())
		}
		if err != nil {
			logger.Error("Failed to initialize application policy", "error", err)
			m.disconnectMarker.MarkDisconnected()
		}
	}
}

// GetFilters returns a copy of current filters (thread-safe)
func (m *Manager) GetFilters() []*management.Filter {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return cloneFilters(m.filters)
}

// GetFilterCount returns the number of active filters (thread-safe)
func (m *Manager) GetFilterCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.filters)
}

// SetInitialFilters sets the initial filters from registration response
func (m *Manager) SetInitialFilters(filters []*management.Filter) error {
	if m.sharedPolicy != nil {
		return nil
	}
	return m.setInitialFilters(filters)
}

func (m *Manager) setInitialFilters(filters []*management.Filter) (err error) {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	desired, effective, err := m.candidate(filters)
	if err != nil {
		return err
	}
	prepared, err := m.prepareApplicationCandidate(effective)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, prepared.Close()) }()
	m.mu.Lock()
	initial := !m.initialApplied
	if !initial && m.policyCoordinator != nil {
		unchanged := m.sameEffectiveFilters(m.filters, effective) && !m.publicationPending.Load()
		m.mu.Unlock()
		// A pending registration owns definitions, never accelerator resources
		// or a baseline that can become stale while the transport reconnects.
		if err := prepared.Close(); err != nil {
			return err
		}
		m.mu.Lock()
		if unchanged {
			m.pendingInitial = nil
			m.hasPendingInitial = false
			m.desiredFilters = desired
			m.mu.Unlock()
			return nil
		}
		m.pendingInitial = desired
		m.hasPendingInitial = true
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()
	return m.applyPreparedCandidate(desired, effective, initial, nil, prepared)
}

func (m *Manager) ApplyPendingInitial() {
	if err := m.ApplyPendingInitialE(); err != nil {
		logger.Error("Failed to apply changed registration filter policy", "error", err)
	}
}

func (m *Manager) ApplyPendingInitialE() error {
	return m.ApplyPendingInitialWithHistoricalReplay(nil)
}

// ApplyPendingInitialWithHistoricalReplay supplies a generation-bound replay
// handoff only to the coordinator of a changed policy. The coordinator may use
// it after fencing and closing the old producer, before draining its session.
// Initial/unchanged policies never release this handoff.
func (m *Manager) ApplyPendingInitialWithHistoricalReplay(startReplay func() error) error {
	if m.sharedPolicy != nil {
		return m.applyPendingSharedPolicyWithHistoricalReplay(startReplay)
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	m.mu.Lock()
	if !m.hasPendingInitial && !m.publicationPending.Load() {
		m.mu.Unlock()
		return nil
	}
	next := m.pendingInitial
	if !m.hasPendingInitial {
		// Published desired state is retained independently of registration
		// staging. Reconcile failed installation without reminting matchers.
		next = cloneFilters(m.desiredFilters)
	}
	m.mu.Unlock()
	if err := m.replaceSnapshotWithHistoricalReplay(next, startReplay); err != nil {
		return err
	}
	m.mu.Lock()
	m.pendingInitial = nil
	m.hasPendingInitial = false
	m.mu.Unlock()
	return nil
}

func filtersEqual(left, right []*management.Filter) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if !proto.Equal(left[i], right[i]) {
			return false
		}
	}
	return true
}

// Older processors can enumerate their ordinary filter catalog in a different
// order at registration and subscription. Application rules are keyed by ID.
// Signed snapshots and the order of BPF decoder terms retain their exact meaning.
func (m *Manager) sameEffectiveFilters(left, right []*management.Filter) bool {
	if filtersEqual(left, right) {
		return true
	}
	if m.sharedPolicy != nil || len(left) != len(right) {
		return false
	}
	// Both effective snapshots have already passed unique-ID validation.
	byID := make(map[string]*management.Filter, len(left))
	for _, filter := range left {
		byID[filter.Id] = filter
	}
	for _, filter := range right {
		if !proto.Equal(byID[filter.Id], filter) {
			return false
		}
	}
	// Active live compilers can observe term order. File replay evaluates each
	// configured clause separately and can accept an ordinary reordered echo.
	return sameBPFPatterns(left, right) || capturePolicyEquivalent(m.captureRestarter, left, right)
}

func containsAnyBPF(filters []*management.Filter) bool {
	for _, filter := range filters {
		if filter != nil && (filter.Type == management.FilterType_FILTER_BPF ||
			filter.Type == management.FilterType_FILTER_RADIUS_USERNAME || filter.Type == management.FilterType_FILTER_RADIUS_MAC ||
			filter.Type == management.FilterType_FILTER_RADIUS_ATTRIBUTE || filter.Type == management.FilterType_FILTER_RADIUS_COMPOUND) {
			return true
		}
	}
	return false
}

// Subscribe subscribes to filter updates from processor
func (m *Manager) Subscribe(ctx, connCtx context.Context, mgmtClient management.ManagementServiceClient) {
	if m.sharedPolicy != nil {
		m.subscribeSharedPolicy(ctx, connCtx)
		return
	}
	logger.Debug("Subscribe() called", "hunter_id", m.hunterID)
	logger.Info("Subscribing to filter updates")

	generation := filterregistration.Generation(connCtx)
	requiresConfirmation := len(generation) != 0
	req := &management.FilterRequest{
		HunterId:                     m.hunterID,
		SupportsSnapshot:             true,
		FilterSubscriptionGeneration: generation,
	}

	streamCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(connCtx, cancel)
	defer stop()
	defer cancel()
	stream, err := mgmtClient.SubscribeFilters(streamCtx, req)
	if err != nil {
		if ctx.Err() == nil && connCtx.Err() == nil {
			logger.Error("Failed to subscribe to filters", "error", err)
			m.disconnectMarker.MarkDisconnected()
		}
		return
	}
	if requiresConfirmation {
		headers, err := stream.Header()
		if err != nil || filterregistration.VerifyConfirmation(headers) != nil {
			if ctx.Err() == nil && connCtx.Err() == nil {
				logger.Error("Processor did not confirm the filter subscription registration")
				m.disconnectMarker.MarkDisconnected()
			}
			return
		}
	}

	logger.Info("Filter subscription established")

	// Use a channel with timeout to prevent goroutine leak
	updateCh := make(chan *management.FilterUpdate, constants.ErrorChannelBuffer)
	errCh := make(chan error, constants.ErrorChannelBuffer)
	receiverDone := make(chan struct{})
	defer func() { cancel(); <-receiverDone }()

	go func() {
		defer close(receiverDone)
		defer func() {
			if r := recover(); r != nil {
				logger.Error("Recovered from panic in filter subscription receiver", "panic", r)
			}
		}()
		for {
			// Check context before Recv
			select {
			case <-ctx.Done():
				return
			case <-connCtx.Done():
				return
			default:
			}

			update, err := stream.Recv()
			if err != nil {
				// Only send error if not shutting down
				if ctx.Err() == nil && connCtx.Err() == nil {
					errCh <- err
				}
				return
			}
			select {
			case updateCh <- update:
			case <-ctx.Done():
				return
			case <-connCtx.Done():
				return
			}
		}
	}()

	// Read with periodic timeout check
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-connCtx.Done():
			logger.Debug("Filter subscription: connCtx cancelled", "hunter_id", m.hunterID, "error", connCtx.Err())
			logger.Info("Filter subscription closed (context)")
			return

		case err := <-errCh:
			if ctx.Err() != nil || connCtx.Err() != nil {
				return
			}
			if err == io.EOF {
				logger.Info("Filter subscription closed by processor (EOF)", "hunter_id", m.hunterID)
			} else {
				logger.Error("Filter subscription error", "hunter_id", m.hunterID, "error", err)
			}
			logger.Debug("Filter subscription: calling MarkDisconnected()", "hunter_id", m.hunterID)
			m.disconnectMarker.MarkDisconnected()
			return

		case update := <-updateCh:
			if ctx.Err() != nil || connCtx.Err() != nil {
				return
			}
			logger.Debug("Filter subscription: received update", "hunter_id", m.hunterID, "update_type", update.UpdateType)
			m.handleUpdate(update)

		case <-ticker.C:
			// Periodic keepalive check
			logger.Debug("Filter subscription: periodic check", "hunter_id", m.hunterID)
			if ctx.Err() != nil {
				logger.Debug("Filter subscription: main ctx cancelled", "hunter_id", m.hunterID, "error", ctx.Err())
				return
			}
		}
	}
}

// handleUpdate builds a detached desired candidate before installing any part.
func (m *Manager) handleUpdate(update *management.FilterUpdate) {
	if m.sharedPolicy != nil {
		logger.Error("Rejected unsigned filter update in shared mode")
		m.disconnectMarker.MarkDisconnected()
		return
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	var next []*management.Filter
	if update != nil && update.Snapshot {
		next = update.Filters
	} else {
		m.mu.RLock()
		initialized := m.initialApplied
		m.mu.RUnlock()
		if !initialized {
			logger.Error("Rejected incremental update before initial policy snapshot")
			m.disconnectMarker.MarkDisconnected()
			return
		}
		if update == nil || update.Filter == nil || update.Filter.Id == "" {
			logger.Error("Rejected invalid filter update")
			m.disconnectMarker.MarkDisconnected()
			return
		}
		m.mu.RLock()
		next = cloneFilters(m.desiredFilters)
		m.mu.RUnlock()
		switch update.UpdateType {
		case management.FilterUpdateType_UPDATE_ADD, management.FilterUpdateType_UPDATE_MODIFY:
			found := false
			for i, f := range next {
				if f.Id == update.Filter.Id {
					next[i] = update.Filter
					found = true
					break
				}
			}
			if !found {
				next = append(next, update.Filter)
			}
		case management.FilterUpdateType_UPDATE_DELETE:
			for i, f := range next {
				if f.Id == update.Filter.Id {
					next = append(next[:i], next[i+1:]...)
					break
				}
			}
		default:
			logger.Error("Rejected unknown filter update operation")
			m.disconnectMarker.MarkDisconnected()
			return
		}
	}
	if err := m.replaceSnapshot(next); err != nil {
		logger.Error("Failed to apply filter policy candidate", "error", err)
		m.disconnectMarker.MarkDisconnected()
	}
}

func cloneFilters(filters []*management.Filter) []*management.Filter {
	var current []*management.Filter
	for _, f := range filters {
		if f == nil {
			current = append(current, nil)
		} else {
			current = append(current, proto.Clone(f).(*management.Filter))
		}
	}
	return current
}

// replaceSnapshot replaces the complete registration/reconnect policy, including
// deleted filters. Publish once so application matching never sees partial policy.
func (m *Manager) replaceSnapshot(filters []*management.Filter) error {
	return m.replaceSnapshotWithHistoricalReplay(filters, nil)
}

func (m *Manager) replaceSnapshotWithHistoricalReplay(filters []*management.Filter, startReplay func() error) error {
	desired, current, err := m.candidate(filters)
	if err != nil {
		return err
	}
	return m.applyCandidate(desired, current, false, startReplay)
}

// sameBPFPatterns preserves the exact ordered sequence of effective BPF
// patterns. Encapsulation terms such as vlan and mpls change subsequent decoder
// offsets, so OR branches cannot be reordered or deduplicated safely.
func sameBPFPatterns(left, right []*management.Filter) bool {
	patterns := func(filters []*management.Filter) []string {
		var result []string
		for _, filter := range filters {
			if filter != nil && filter.Enabled && filter.Type == management.FilterType_FILTER_BPF && filter.Pattern != "" {
				result = append(result, filter.Pattern)
			}
		}
		return result
	}
	return slices.Equal(patterns(left), patterns(right))
}

func capturePolicyEquivalent(restarter CaptureRestarter, previous, current []*management.Filter) bool {
	if comparator, ok := restarter.(interface {
		CapturePolicyEquivalent([]*management.Filter, []*management.Filter) bool
	}); ok {
		return comparator.CapturePolicyEquivalent(previous, current)
	}
	hasRADIUS := func(filters []*management.Filter) bool {
		for _, filter := range filters {
			if filter != nil && filter.Enabled && sharedfilter.IsRADIUSFilter(filter.Type) {
				return true
			}
		}
		return false
	}
	// Older restarters cannot expose the complete kernel expression. Conservatively
	// preserve their RADIUS widening boundary in addition to exact BPF patterns.
	return sameBPFPatterns(previous, current) && hasRADIUS(previous) == hasRADIUS(current)
}

// applyCandidate publishes ordinary manager state inside the chosen installation
// callback, before the producer coordinator can release its policy boundary.
func (m *Manager) applyCandidate(desired, current []*management.Filter, initial bool, startReplay func() error) (err error) {
	prepared, err := m.prepareApplicationCandidate(current)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, prepared.Close()) }()
	return m.applyPreparedCandidate(desired, current, initial, startReplay, prepared)
}

func (m *Manager) applyPreparedCandidate(desired, current []*management.Filter, initial bool, startReplay func() error, prepared sharedfilter.PreparedApplicationPolicy) error {
	m.mu.RLock()
	previous := cloneFilters(m.filters)
	previousInitialApplied := m.initialApplied
	updater := m.appFilterUpdater
	coordinator := m.policyCoordinator
	unchanged := m.sameEffectiveFilters(previous, current)
	m.mu.RUnlock()
	initial = initial || !previousInitialApplied
	retryCapture := unchanged && !initial && m.publicationPending.Load()
	if unchanged && !initial && !retryCapture {
		m.mu.Lock()
		m.desiredFilters = cloneFilters(desired)
		m.pendingInitial = nil
		m.hasPendingInitial = false
		m.initialApplied = true
		m.mu.Unlock()
		return nil
	}
	needsRestart := retryCapture || containsAnyBPF(previous) || containsAnyBPF(current)
	published := false
	publishPolicyState := func() error {
		if !retryCapture {
			if err := prepared.Commit(); err != nil {
				return fmt.Errorf("install application policy: %w", err)
			}
		}
		// Publication is never undone by recompiling the previous definitions:
		// that would recreate selecting lifetimes for already revoked bytes.
		m.publicationPending.Store(true)
		m.mu.Lock()
		m.filters = cloneFilters(current)
		m.desiredFilters = cloneFilters(desired)
		m.pendingInitial = nil
		m.hasPendingInitial = false
		m.initialApplied = true
		m.mu.Unlock()
		published = true
		return nil
	}
	var publishOnce sync.Once
	var publishErr error
	publishPolicy := func() error {
		publishOnce.Do(func() { publishErr = publishPolicyState() })
		return publishErr
	}
	var installOnce sync.Once
	var installErr error
	install := func(action func() error) func() error {
		return func() error {
			installOnce.Do(func() {
				installErr = action()
				if publishErr != nil && !errors.Is(installErr, publishErr) {
					installErr = errors.Join(installErr, publishErr)
				}
				if published {
					// Retire old/candidate resources while the producer boundary is
					// still held, so cleanup failure cannot escape as fake rollback.
					installErr = errors.Join(installErr, prepared.Close())
				}
				if installErr == nil && !published {
					installErr = errors.New("capture policy owner did not publish candidate")
				}
				if installErr == nil {
					m.publicationPending.Store(false)
				} else if published {
					installErr = &sharedfilter.PolicyPublicationError{Err: installErr}
				}
			})
			return installErr
		}
	}
	hotReload := install(publishPolicy)
	initialApply := install(func() error {
		if publisher, ok := m.captureRestarter.(interface {
			PublishInitialCapturePolicy([]*management.Filter, func() error) error
		}); ok {
			return publisher.PublishInitialCapturePolicy(cloneFilters(current), publishPolicy)
		}
		if containsAnyBPF(current) {
			if err := m.captureRestarter.ApplyInitialFilters(cloneFilters(current)); err != nil {
				return err
			}
		}
		return publishPolicy()
	})
	apply := install(func() error {
		if needsRestart || updater == nil || coordinator != nil {
			if publisher, ok := m.captureRestarter.(interface {
				PublishCapturePolicy([]*management.Filter, func() error) error
			}); ok {
				// The source owner joins old handles before publication and opens
				// replacement receivers afterward. The coordinator separately owns
				// exact queue/producer drainage around this callback.
				return publisher.PublishCapturePolicy(cloneFilters(current), publishPolicy)
			}
			// Compatibility restarters cannot expose the source publication point.
			// Retain honest postpublication failure instead of fake rollback.
			if updater != nil {
				if err := publishPolicy(); err != nil {
					return err
				}
			}
			if err := m.captureRestarter.Restart(cloneFilters(current)); err != nil {
				return err
			}
			if published {
				return nil
			}
		}
		return publishPolicy()
	})
	var err error
	startupBoundary := initial
	if startup, ok := coordinator.(interface{ RequiresInitialPolicyBoundary() bool }); ok {
		startupBoundary = startupBoundary || startup.RequiresInitialPolicyBoundary()
	}
	if startupBoundary {
		if owner, ok := coordinator.(initialPolicyCoordinator); ok {
			err = owner.ApplyInitialPolicyChange(initialApply, apply)
		} else {
			err = initialApply()
		}
	} else if application, ok := coordinator.(applicationPolicyCoordinator); ok && updater != nil && !retryCapture && capturePolicyEquivalent(m.captureRestarter, previous, current) {
		err = application.ApplyApplicationPolicyChange(hotReload, apply, startReplay)
	} else if scoped, ok := coordinator.(interface {
		ApplyPolicyChangeWithHistoricalReplay(func() error, func() error) error
	}); ok && startReplay != nil {
		err = scoped.ApplyPolicyChangeWithHistoricalReplay(apply, startReplay)
	} else if coordinator != nil {
		err = coordinator.ApplyPolicyChange(apply)
	} else {
		err = apply()
	}
	if err == nil {
		err = installErr
	}
	if err == nil && !published {
		err = errors.New("policy coordinator did not install candidate")
	}
	if err != nil && published {
		m.publicationPending.Store(true)
		if !sharedfilter.IsPolicyPublished(err) {
			err = &sharedfilter.PolicyPublicationError{Err: err}
		}
	}
	return err
}
