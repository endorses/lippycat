//go:build hunter || all

package filtering

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/constants"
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

// Manager handles filter subscription and updates from processor
type Manager struct {
	hunterID     string
	sharedPolicy *sharedPolicyConsumer
	// Serialize state changes through capture/application publication.
	applyMu sync.Mutex
	mu      sync.RWMutex
	filters []*management.Filter

	// Dependencies
	captureRestarter  CaptureRestarter
	disconnectMarker  DisconnectMarker
	appFilterUpdater  ApplicationFilterUpdater // Optional: for hot-reload of app-level filters
	policyCoordinator PolicyChangeCoordinator
	initialApplied    bool
	pendingInitial    []*management.Filter
	hasPendingInitial bool
	filterValidator   func([]*management.Filter) error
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
	m.mu.Lock()
	m.appFilterUpdater = updater
	filters := cloneFilters(m.filters)
	applied := m.initialApplied
	m.mu.Unlock()
	// Cached policy may precede Start's matcher; publish the verified snapshot.
	if applied && updater != nil {
		updater.UpdateFilters(filters)
	}
}

// GetFilters returns a copy of current filters (thread-safe)
func (m *Manager) GetFilters() []*management.Filter {
	m.mu.RLock()
	defer m.mu.RUnlock()

	// Return a copy to prevent external modification
	filtersCopy := make([]*management.Filter, len(m.filters))
	copy(filtersCopy, m.filters)
	return filtersCopy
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

func (m *Manager) setInitialFilters(filters []*management.Filter) error {
	if m.filterValidator != nil {
		if err := m.filterValidator(filters); err != nil {
			return err
		}
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	m.mu.Lock()
	// Packet forwarding can reconcile immediately. Event forwarding waits for
	// the transport to start before publishing a new policy/session boundary.
	if m.policyCoordinator == nil && (m.initialApplied || len(m.filters) > 0) {
		m.mu.Unlock()
		return m.replaceSnapshot(filters)
	}
	if m.initialApplied {
		if filtersEqual(m.filters, filters) {
			m.mu.Unlock()
			return nil
		}
		m.pendingInitial = cloneFilters(filters)
		m.hasPendingInitial = true
		m.mu.Unlock()
		return nil
	}
	appFilterUpdater := m.appFilterUpdater
	m.mu.Unlock()

	// Update application filter if configured (for hot-reload support)
	// Note: Phase 2 removed sipusers sync - ApplicationFilter handles all filter types
	if appFilterUpdater != nil {
		appFilterUpdater.UpdateFilters(filters)
	}
	if containsAnyBPF(filters) {
		if err := m.captureRestarter.ApplyInitialFilters(filters); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.initialApplied = true
	m.filters = append([]*management.Filter(nil), filters...)
	m.mu.Unlock()
	return nil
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
	if !m.hasPendingInitial {
		m.mu.Unlock()
		return nil
	}
	next := m.pendingInitial
	m.pendingInitial = nil
	m.hasPendingInitial = false
	m.mu.Unlock()
	return m.replaceSnapshotWithHistoricalReplay(next, startReplay)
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

	req := &management.FilterRequest{
		HunterId:         m.hunterID,
		SupportsSnapshot: true,
	}

	stream, err := mgmtClient.SubscribeFilters(ctx, req)
	if err != nil {
		logger.Error("Failed to subscribe to filters", "error", err)
		m.disconnectMarker.MarkDisconnected()
		return
	}

	logger.Info("Filter subscription established")

	// Use a channel with timeout to prevent goroutine leak
	updateCh := make(chan *management.FilterUpdate, constants.ErrorChannelBuffer)
	errCh := make(chan error, constants.ErrorChannelBuffer)

	go func() {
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
		case <-connCtx.Done():
			logger.Debug("Filter subscription: connCtx cancelled", "hunter_id", m.hunterID, "error", connCtx.Err())
			logger.Info("Filter subscription closed (context)")
			return

		case err := <-errCh:
			if err == io.EOF {
				logger.Info("Filter subscription closed by processor (EOF)", "hunter_id", m.hunterID)
			} else {
				logger.Error("Filter subscription error", "hunter_id", m.hunterID, "error", err)
			}
			logger.Debug("Filter subscription: calling MarkDisconnected()", "hunter_id", m.hunterID)
			m.disconnectMarker.MarkDisconnected()
			return

		case update := <-updateCh:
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

// handleUpdate applies filter updates from processor
// Routes updates by filter type: BPF filters require restart, app-level filters hot-reload
func (m *Manager) handleUpdate(update *management.FilterUpdate) {
	if m.sharedPolicy != nil {
		logger.Error("Rejected unsigned filter update in shared mode")
		m.disconnectMarker.MarkDisconnected()
		return
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	if update != nil && update.Snapshot {
		if err := m.replaceSnapshot(update.Filters); err != nil {
			logger.Error("Failed to apply filter snapshot", "error", err)
		}
		return
	}
	if update == nil || update.Filter == nil {
		logger.Warn("Ignoring invalid filter update", "operation", "no-op")
		return
	}

	logger.Info("Received filter update",
		"type", update.UpdateType,
		"filter_id", update.Filter.Id,
		"filter_type", update.Filter.Type)

	m.mu.Lock()
	previousFilters := append([]*management.Filter(nil), m.filters...)
	filtersChanged := false
	// A type change can remove a BPF restriction even when the replacement is
	// an application filter. Inspect the installed filter before replacing it.
	needsRestart := m.containsBPFFilter(update.Filter)
	for _, f := range m.filters {
		if f.Id == update.Filter.Id && m.containsBPFFilter(f) {
			needsRestart = true
			break
		}
	}

	switch update.UpdateType {
	case management.FilterUpdateType_UPDATE_ADD, management.FilterUpdateType_UPDATE_MODIFY:
		// MODIFY is an idempotent upsert. This is important when a filter's
		// target scope expands: newly included hunters have never seen the ID.
		found := false
		modified := false
		newFilters := make([]*management.Filter, 0, len(m.filters)+1)
		for _, f := range m.filters {
			if f.Id == update.Filter.Id {
				if !found {
					found = true
					modified = !proto.Equal(f, update.Filter)
					newFilters = append(newFilters, update.Filter)
				} else {
					// Collapse any pre-existing duplicate IDs while upserting.
					modified = true
				}
				continue
			}
			newFilters = append(newFilters, f)
		}
		if !found {
			newFilters = append(newFilters, update.Filter)
			filtersChanged = true
			logger.Info("Filter installed from modify update",
				"operation", "modify-as-add",
				"filter_id", update.Filter.Id,
				"pattern", update.Filter.Pattern)
		} else if modified {
			filtersChanged = true
			logger.Info("Filter modified",
				"operation", "modify",
				"filter_id", update.Filter.Id,
				"pattern", update.Filter.Pattern)
		} else {
			logger.Info("Filter update made no change",
				"operation", "no-op",
				"filter_id", update.Filter.Id,
				"update_type", update.UpdateType)
		}
		m.filters = newFilters

	case management.FilterUpdateType_UPDATE_DELETE:
		// Delete filter
		for i, f := range m.filters {
			if f.Id == update.Filter.Id {
				m.filters = append(m.filters[:i], m.filters[i+1:]...)
				filtersChanged = true
				logger.Info("Filter deleted", "operation", "delete", "filter_id", update.Filter.Id)
				break
			}
		}
		if !filtersChanged {
			logger.Info("Filter update made no change",
				"operation", "no-op",
				"filter_id", update.Filter.Id,
				"update_type", update.UpdateType)
		}
	}

	if m.filterValidator != nil {
		if err := m.filterValidator(m.filters); err != nil {
			m.filters = previousFilters
			m.mu.Unlock()
			logger.Error("Rejected incompatible source filter update", "error", err)
			m.disconnectMarker.MarkDisconnected()
			return
		}
	}
	// Get current filters and appFilterUpdater before unlocking
	currentFilters := append([]*management.Filter(nil), m.filters...)
	appFilterUpdater := m.appFilterUpdater
	policyCoordinator := m.policyCoordinator
	m.mu.Unlock()

	// Apply filters based on type
	if filtersChanged {
		apply := func() error {
			if needsRestart {
				if appFilterUpdater != nil {
					appFilterUpdater.UpdateFilters(currentFilters)
				}
				logger.Info("BPF filter changed, restarting capture", "active_filters", len(currentFilters))

				return m.captureRestarter.Restart(currentFilters)
			} else if appFilterUpdater != nil {
				// Application-level filter changed - hot-reload without restart
				// Note: Phase 2 removed sipusers sync - ApplicationFilter handles all filter types
				logger.Info("Application-level filter changed, hot-reloading (no restart)",
					"active_filters", len(currentFilters))

				// Update application filter without restarting capture
				appFilterUpdater.UpdateFilters(currentFilters)
				if policyCoordinator != nil {
					return m.captureRestarter.Restart(currentFilters)
				}
				return nil
			} else {
				// No app filter updater - fall back to restart (backward compatibility)
				logger.Info("Application-level filter changed but no updater set, restarting capture",
					"active_filters", len(currentFilters))

				return m.captureRestarter.Restart(currentFilters)
			}
		}
		var err error
		if policyCoordinator != nil {
			err = policyCoordinator.ApplyPolicyChange(apply)
		} else {
			err = apply()
		}
		if err != nil {
			m.mu.Lock()
			m.filters = previousFilters
			m.mu.Unlock()
			logger.Error("Failed to apply filter policy change", "error", err)
		}
	}
}

// containsBPFFilter checks whether a filter changes kernel capture visibility.
// RADIUS filters expand visibility to competing requests and responses.
func (m *Manager) containsBPFFilter(filter *management.Filter) bool {
	return filter.Type == management.FilterType_FILTER_BPF ||
		filter.Type == management.FilterType_FILTER_RADIUS_USERNAME || filter.Type == management.FilterType_FILTER_RADIUS_MAC ||
		filter.Type == management.FilterType_FILTER_RADIUS_ATTRIBUTE || filter.Type == management.FilterType_FILTER_RADIUS_COMPOUND
}

func cloneFilters(filters []*management.Filter) []*management.Filter {
	var current []*management.Filter
	for _, f := range filters {
		if f != nil {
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
	if m.filterValidator != nil {
		if err := m.filterValidator(filters); err != nil {
			return err
		}
	}
	current := cloneFilters(filters)
	m.mu.Lock()
	previous := m.filters
	updater := m.appFilterUpdater
	coordinator := m.policyCoordinator
	unchanged := filtersEqual(previous, current)
	m.mu.Unlock()
	if unchanged {
		return nil
	}
	needsRestart := containsAnyBPF(previous) || containsAnyBPF(current)
	apply := func() error {
		if updater != nil {
			updater.UpdateFilters(current)
		}
		if needsRestart || updater == nil || coordinator != nil {
			return m.captureRestarter.Restart(current)
		}
		return nil
	}
	var err error
	if scoped, ok := coordinator.(interface {
		ApplyPolicyChangeWithHistoricalReplay(func() error, func() error) error
	}); ok && startReplay != nil {
		err = scoped.ApplyPolicyChangeWithHistoricalReplay(apply, startReplay)
	} else if coordinator != nil {
		err = coordinator.ApplyPolicyChange(apply)
	} else {
		err = apply()
	}
	if err != nil {
		if updater != nil {
			updater.UpdateFilters(previous)
		}
		return err
	}
	m.mu.Lock()
	m.filters = current
	m.mu.Unlock()
	return nil
}
