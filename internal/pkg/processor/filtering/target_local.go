// Package filtering - LocalTarget Implementation
//
// LocalTarget implements the FilterTarget interface for applying filters locally
// in standalone "tap" mode. It converts management filters to BPF expressions
// and routes application-layer filters (VoIP) to ApplicationFilter.
//
// Architecture:
//
//	Management Filter → LocalTarget → BPF (kernel) + ApplicationFilter (userspace)
//
// Filter routing:
//   - FILTER_BPF, FILTER_IP_ADDRESS → BPF (kernel-level)
//   - FILTER_SIP_USER, FILTER_PHONE_NUMBER, FILTER_CALL_ID, FILTER_CODEC → ApplicationFilter
package filtering

import (
	"errors"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/bpfutil"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"google.golang.org/protobuf/proto"
)

// BPFUpdater is an interface for updating BPF filters on a capture source.
// LocalSource implements this interface via SetBPFFilter.
type BPFUpdater interface {
	SetBPFFilter(filter string) error
}

// AppFilterUpdater is an interface for updating application-layer filters.
// hunter.ApplicationFilter implements this interface.
type AppFilterUpdater interface {
	UpdateFiltersChecked(filters []*management.Filter) error
}

// LocalFilterPolicy is a detached snapshot of the effective local filtering
// policy. Slices and protobuf messages are cloned before a policy is handed to
// a coordinator, so coordinator-side mutation cannot alter LocalTarget state.
type LocalFilterPolicy struct {
	BaseBPF            string
	BPFExpression      string
	CapturePredicate   *bpfutil.Predicate
	Filters            []*management.Filter
	ApplicationFilters []*management.Filter
}

// LocalFilterChange describes one effective local-policy transition.
type LocalFilterChange struct {
	Previous LocalFilterPolicy
	Next     LocalFilterPolicy
}

// LocalFilterCoordinator performs a local filter transition at a capture and
// producer-session boundary. LocalTarget commits its candidate state only when
// this method succeeds.
type LocalFilterCoordinator interface {
	ReconcileLocalFilterChange(change LocalFilterChange) error
}

// LocalFilterMetadataPublisher publishes equivalent matcher metadata without
// replacing capture, protocol owners or the producer session.
type LocalFilterMetadataPublisher interface {
	PublishLocalFilterMetadata(policy LocalFilterPolicy) error
}

// ApplyApplicationPolicy applies a prepared userspace policy while capture is quiesced.
func (t *LocalTarget) ApplyApplicationPolicy(policy LocalFilterPolicy) error {
	t.mu.RLock()
	appFilter := t.appFilterFunc
	t.mu.RUnlock()
	return updateApplicationPolicy(appFilter, policy.ApplicationFilters)
}

// ApplyEquivalentApplicationPolicy validates metadata publication at the
// receiving owner as well as the proposing target. It cannot initialize policy
// or replace capture predicates, removals, scope or task authority.
func (t *LocalTarget) ApplyEquivalentApplicationPolicy(policy LocalFilterPolicy) error {
	app, err := t.validateEquivalentApplicationPolicy(policy)
	if err != nil {
		return err
	}
	return updateApplicationPolicy(app, policy.ApplicationFilters)
}

func (t *LocalTarget) validateEquivalentApplicationPolicy(policy LocalFilterPolicy) (AppFilterUpdater, error) {
	t.mu.RLock()
	initialized := t.policyInitialized
	current := clonePolicy(t.effectivePolicy)
	app := t.appFilterFunc
	var proposed *LocalFilterPolicy
	if t.pendingMetadata != nil {
		snapshot := clonePolicy(*t.pendingMetadata)
		proposed = &snapshot
	}
	t.mu.RUnlock()
	if proposed == nil || proposed.BaseBPF != policy.BaseBPF || proposed.BPFExpression != policy.BPFExpression || !proposed.CapturePredicate.Equal(policy.CapturePredicate) || !filterSlicesEqual(proposed.Filters, policy.Filters) || !filterSlicesEqual(proposed.ApplicationFilters, policy.ApplicationFilters) {
		return nil, errors.New("local metadata publication is not owned by a pending target mutation")
	}
	if !initialized {
		return nil, errors.New("local metadata publication requires initialized policy")
	}
	// Reproject at the receiver: a caller cannot disguise a retargeted matcher
	// as metadata by providing an unchanged declared effective filter list.
	canonical, err := sharedfilter.DeduplicateFilterDefinitions(policy.Filters)
	if err != nil {
		return nil, ErrFilterInvalid
	}
	filters := make(map[string]*management.Filter, len(canonical))
	for _, filter := range canonical {
		filters[filter.Id] = filter
	}
	projected, err := t.buildPolicy(policy.BaseBPF, filters)
	if err != nil {
		return nil, err
	}
	if !effectivePoliciesEqual(current, projected) || !effectivePoliciesEqual(projected, policy) || !filterSlicesEqual(projected.ApplicationFilters, policy.ApplicationFilters) {
		return nil, errors.New("local metadata publication changes effective policy")
	}
	return app, nil
}

func updateApplicationPolicy(app AppFilterUpdater, filters []*management.Filter) error {
	if app == nil {
		return nil
	}
	return app.UpdateFiltersChecked(cloneFilterSlice(filters))
}

// LocalTarget implements FilterTarget for local standalone capture mode.
// It applies BPF filters at the kernel level and routes VoIP filters
// to an ApplicationFilter for userspace matching.
type LocalTarget struct {
	sourceID           string
	effectivePolicy    LocalFilterPolicy
	policyInitialized  bool
	pendingMetadata    *LocalFilterPolicy
	pendingApplication *localPreparedApplicationPolicy
	publicationPending atomic.Bool
	centralOnlyFilters bool
	processorMedia     bool
	mu                 sync.RWMutex
	mutationMu         sync.Mutex

	// Active filters indexed by ID
	filters map[string]*management.Filter

	// Base BPF filter (from command line or config)
	baseBPF                string
	transportExclusion     string
	applicationIPSelectors bool // immutable; opt-in media admission publishes these to maps

	// Dependencies (optional, set via Set* methods)
	bpfUpdater    BPFUpdater
	appFilterFunc AppFilterUpdater
	coordinator   LocalFilterCoordinator

	// lastAppliedBPF is only valid when hasAppliedBPF is true. Keeping the
	// boolean separate matters because an empty expression is a real applied
	// state (it clears the kernel filter).
	lastAppliedBPF string
	hasAppliedBPF  bool
}

// SetCoordinator installs the owner of capture/session filter boundaries.
func (t *LocalTarget) SetCoordinator(coordinator LocalFilterCoordinator) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.coordinator = coordinator
}

// LocalTargetConfig contains configuration for LocalTarget.
type LocalTargetConfig struct {
	// SourceID is the exact local capture identity used by TargetHunters.
	// Empty retains the standalone source default "local".
	SourceID       string
	ProcessorMedia bool
	// CentralOnlyFilters keeps local-only selectors out of capture configuration.
	// The processor's parsed SIP matcher owns their selection instead.
	CentralOnlyFilters bool
	// BaseBPF is the initial BPF filter expression from CLI/config.
	// This filter is always applied in addition to any dynamic filters.
	BaseBPF string
	// ApplicationIPSelectors routes IP/CIDR selectors through userspace matching
	// and its admission-map observer. Explicit BPF restrictions still use BPF.
	ApplicationIPSelectors bool
}

// NewLocalTarget creates a new LocalTarget for local filtering.
func NewLocalTarget(cfg LocalTargetConfig) *LocalTarget {
	if cfg.SourceID == "" {
		cfg.SourceID = "local"
	}
	return &LocalTarget{
		sourceID:               cfg.SourceID,
		effectivePolicy:        LocalFilterPolicy{BaseBPF: cfg.BaseBPF, BPFExpression: cfg.BaseBPF},
		centralOnlyFilters:     cfg.CentralOnlyFilters,
		processorMedia:         cfg.ProcessorMedia,
		filters:                make(map[string]*management.Filter),
		baseBPF:                cfg.BaseBPF,
		applicationIPSelectors: cfg.ApplicationIPSelectors,
	}
}

// SetBPFUpdater sets the BPF updater for applying kernel-level filters.
// The updater is typically a LocalSource instance.
func (t *LocalTarget) SetBPFUpdater(updater BPFUpdater) {
	t.mutationMu.Lock()
	defer t.mutationMu.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.bpfUpdater = updater
	// A replacement updater has independent state and must receive the current
	// expression on the next reconciliation.
	t.hasAppliedBPF = false
}

// SetApplicationFilter sets the application filter for VoIP filtering.
// The filter is typically a hunter.ApplicationFilter instance.
func (t *LocalTarget) SetApplicationFilter(filter AppFilterUpdater) {
	t.mutationMu.Lock()
	defer t.mutationMu.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.appFilterFunc = filter
}

var ErrLocalFilterCapability = errors.New("local filter capability is unavailable")

// ValidateFilter checks the detached candidate without changing capture or policy.
// Link-type-specific BPF validation is delegated when the source can provide it.
func (t *LocalTarget) validateFilterCapability(filter *management.Filter) error {
	if filter == nil {
		return ErrFilterInvalid
	}
	if t.centralOnlyFilters && filter.DistributionScope == management.FilterDistributionScope_FILTER_DISTRIBUTION_SCOPE_LOCAL_ONLY {
		_, err := sharedfilter.CompileSIPFilters([]*management.Filter{filter})
		if err != nil {
			return ErrFilterInvalid
		}
		switch filter.Type {
		case management.FilterType_FILTER_SIP_USER, management.FilterType_FILTER_SIP_URI, management.FilterType_FILTER_PHONE_NUMBER, management.FilterType_FILTER_CALL_ID, management.FilterType_FILTER_IP_ADDRESS:
			return nil
		default:
			return ErrLocalFilterCapability
		}
	}
	if t.processorMedia && filter.Enabled && filter.Type == management.FilterType_FILTER_IP_ADDRESS {
		return ErrLocalFilterCapability
	}
	if (filter.Enabled || sharedfilter.IsRADIUSFilter(filter.Type)) && !t.SupportsFilterType(filter.Type) {
		return ErrLocalFilterCapability
	}
	if filter.Type == management.FilterType_FILTER_IP_ADDRESS && filter.Enabled {
		if strings.Contains(filter.Pattern, "/") {
			if _, _, err := net.ParseCIDR(filter.Pattern); err != nil {
				return ErrFilterInvalid
			}
		} else if net.ParseIP(filter.Pattern) == nil {
			return ErrFilterInvalid
		}
	}
	return nil
}

// Typed file sources preflight the same independent clauses they will execute.
func validateTargetBPF(updater BPFUpdater, policy LocalFilterPolicy) error {
	if validator, ok := updater.(interface {
		ValidateCapturePredicate(string, *bpfutil.Predicate) error
	}); ok {
		return validator.ValidateCapturePredicate(policy.BPFExpression, policy.CapturePredicate)
	}
	if validator, ok := updater.(interface{ ValidateBPFFilter(string) error }); ok {
		return validator.ValidateBPFFilter(policy.BPFExpression)
	}
	return nil
}

func (t *LocalTarget) ValidateFilter(filter *management.Filter) error {
	if filter == nil || filter.Id == "" {
		return ErrFilterInvalid
	}
	t.mutationMu.Lock()
	defer t.mutationMu.Unlock()
	_, next, err := t.candidateState(func(filters map[string]*management.Filter) { filters[filter.Id] = cloneFilter(filter) })
	if err != nil {
		return err
	}
	t.mu.RLock()
	updater := t.bpfUpdater
	t.mu.RUnlock()
	if err := validateTargetBPF(updater, next.policy); err != nil {
		return ErrFilterInvalid
	}
	return nil
}

// ApplyFilter adds or updates a filter.
// Returns 1 if the filter was applied successfully, 0 otherwise.
func (t *LocalTarget) ApplyFilter(filter *management.Filter) (uint32, error) {
	t.mutationMu.Lock()
	defer t.mutationMu.Unlock()
	if filter == nil || filter.Id == "" {
		return 0, nil
	}

	previous, next, err := t.candidateState(func(filters map[string]*management.Filter) {
		filters[filter.Id] = cloneFilter(filter)
	})
	if err != nil {
		return 0, err
	}
	_, exists := previous.filters[filter.Id]

	action := "added"
	if exists {
		action = "updated"
	}

	logger.Debug("LocalTarget filter "+action,
		"filter_type", filter.Type)

	if err := t.installCandidate(previous, next); err != nil {
		return 0, &localPolicyApplicationError{"failed to apply filter", err}
	}

	return 1, nil
}

// ApplyFilterBatch adds or updates multiple filters in a single operation.
// This is more efficient than calling ApplyFilter repeatedly because it only
// rebuilds the Aho-Corasick automaton once at the end.
// Returns the number of filters applied successfully.
func (t *LocalTarget) ApplyFilterBatch(filters []*management.Filter) (uint32, error) {
	t.mutationMu.Lock()
	defer t.mutationMu.Unlock()
	canonical, err := sharedfilter.DeduplicateFilterDefinitions(filters)
	if err != nil {
		return 0, ErrFilterInvalid
	}
	filters = canonical
	var count uint32
	previous, next, err := t.candidateState(func(candidate map[string]*management.Filter) {
		for _, filter := range filters {
			if filter == nil || filter.Id == "" {
				continue
			}
			candidate[filter.Id] = cloneFilter(filter)
			count++
		}
	})
	if err != nil {
		return 0, err
	}

	// Runtime counts come from the same applicable projection as the matchers.
	enabledApp := len(next.policy.ApplicationFilters)
	disabledCount := 0
	for _, f := range next.filters {
		if !f.Enabled {
			disabledCount++
		}
	}
	logger.Info("LocalTarget batch filter update",
		"total_count", count,
		"enabled_app_filters", enabledApp,
		"disabled_count", disabledCount)

	// Apply all filters once
	if err := t.installCandidate(previous, next); err != nil {
		return 0, &localPolicyApplicationError{"failed to apply filters", err}
	}

	return count, nil
}

// RemoveFilter removes a filter by ID.
// Returns 1 if the filter was removed successfully, 0 if not found.
func (t *LocalTarget) RemoveFilter(filterID string) (uint32, error) {
	t.mutationMu.Lock()
	defer t.mutationMu.Unlock()
	if filterID == "" {
		return 0, nil
	}

	previous, next, err := t.candidateState(func(filters map[string]*management.Filter) {
		delete(filters, filterID)
	})
	if err != nil {
		return 0, err
	}
	_, exists := previous.filters[filterID]
	if !exists {
		return 0, nil
	}

	logger.Debug("LocalTarget filter removed")

	// Re-apply remaining filters
	if err := t.installCandidate(previous, next); err != nil {
		return 0, &localPolicyApplicationError{"failed to reapply filters after removal", err}
	}

	return 1, nil
}

// StageInitialFilters loads desired store state before serving mutations or
// waiting for shared authority. It does not publish matchers, capture policy or
// initialization. Subsequent namespace replacement merges operator-local edits
// under the same mutation lock as ordinary updates and removals.
func (t *LocalTarget) StageInitialFilters(filters []*management.Filter) error {
	t.mutationMu.Lock()
	defer t.mutationMu.Unlock()
	t.mu.RLock()
	initialized, base := t.policyInitialized, t.baseBPF
	t.mu.RUnlock()
	if initialized {
		return errors.New("cannot stage desired filters after policy publication")
	}
	canonical, err := sharedfilter.DeduplicateFilterDefinitions(filters)
	if err != nil {
		return ErrFilterInvalid
	}
	candidate := make(map[string]*management.Filter, len(canonical))
	for _, filter := range canonical {
		candidate[filter.Id] = filter
	}
	if _, err := t.buildPolicy(base, candidate); err != nil {
		return err
	}
	t.mu.Lock()
	t.filters = cloneFilterMap(candidate)
	t.mu.Unlock()
	return nil
}

// IsPolicyInitialized reports whether a complete local policy has been
// successfully published, including authoritative empty state.
func (t *LocalTarget) IsPolicyInitialized() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.policyInitialized
}

// GetActiveFilters returns all currently active filters.
func (t *LocalTarget) GetActiveFilters() []*management.Filter {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return cloneFilterSlice(t.effectivePolicy.Filters)
}

// SupportsFilterType returns true if this target can handle the given filter type.
// LocalTarget supports BPF and IP_ADDRESS at kernel level, and VoIP filters
// via ApplicationFilter.
func (t *LocalTarget) SupportsFilterType(filterType management.FilterType) bool {
	if sharedfilter.IsRADIUSFilter(filterType) {
		t.mu.RLock()
		defer t.mu.RUnlock()
		source, ok := t.bpfUpdater.(interface{ SupportsRADIUS() bool })
		matcher, matchOK := t.appFilterFunc.(interface{ SupportsRADIUS() bool })
		return ok && matchOK && source.SupportsRADIUS() && matcher.SupportsRADIUS()
	}
	switch filterType {
	case management.FilterType_FILTER_BPF:
		return true
	}
	t.mu.RLock()
	app := t.appFilterFunc
	t.mu.RUnlock()
	if capabilities, ok := app.(interface {
		SupportsFilterType(management.FilterType) bool
	}); ok {
		return capabilities.SupportsFilterType(filterType)
	}
	// IP also supplies application attribution when a matcher is installed.
	// Typed matchers must support it; legacy and kernel-only targets retain
	// their established IP capture support.
	if filterType == management.FilterType_FILTER_IP_ADDRESS {
		return true
	}
	// Preserve the established custom-app contract; typed implementations
	// declare their actual compiled families rather than inheriting this list.
	switch filterType {
	case management.FilterType_FILTER_SIP_USER, management.FilterType_FILTER_PHONE_NUMBER,
		management.FilterType_FILTER_CALL_ID, management.FilterType_FILTER_CODEC:
		return app != nil
	default:
		return false
	}
}

// FilterCount returns the number of active filters.
func (t *LocalTarget) FilterCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.effectivePolicy.Filters)
}

func (t *LocalTarget) applyPreparedPolicy(policy LocalFilterPolicy, bpfUpdater BPFUpdater, prepared *localPreparedApplicationPolicy) error {
	filters := policy.Filters

	// Map iteration order is random. Stable ordering prevents an equivalent set
	// of BPF filters from looking changed merely because reconciliation visited
	// them in a different order.
	sort.Slice(filters, func(i, j int) bool {
		return filters[i].Id < filters[j].Id
	})

	bpfExpr := policy.BPFExpression

	// Apply BPF only when its effective expression changed. Phone-number, SIP
	// URI, Call-ID, and codec filters are userspace-only and must not restart
	// live capture when their reconciliation leaves BPF unchanged.
	// mutationMu keeps the policy snapshot and updater stable through application.
	var lastAppliedBPF string
	var hasAppliedBPF bool
	t.mu.RLock()
	if t.bpfUpdater == bpfUpdater {
		lastAppliedBPF = t.lastAppliedBPF
		hasAppliedBPF = t.hasAppliedBPF && policy.CapturePredicate.Equal(t.effectivePolicy.CapturePredicate)
	} else {
		bpfUpdater = t.bpfUpdater
		hasAppliedBPF = false
	}
	t.mu.RUnlock()

	if bpfUpdater != nil && (!hasAppliedBPF || bpfExpr != lastAppliedBPF) {
		logger.Debug("LocalTarget applying BPF filter")
		var err error
		if updater, ok := bpfUpdater.(interface {
			SetCapturePredicate(string, *bpfutil.Predicate) error
		}); ok {
			err = updater.SetCapturePredicate(bpfExpr, policy.CapturePredicate)
		} else {
			err = bpfUpdater.SetBPFFilter(bpfExpr)
		}
		if err != nil {
			if bpfExpr == "" {
				return errors.New("failed to clear BPF filter")
			}
			return errors.New("failed to set BPF filter")
		}

		t.mu.Lock()
		// Do not let a concurrent updater replacement inherit another updater's
		// applied state.
		if t.bpfUpdater == bpfUpdater {
			t.lastAppliedBPF = bpfExpr
			t.hasAppliedBPF = true
		}
		t.mu.Unlock()
	}
	if err := prepared.Commit(); err != nil {
		return err
	}

	return nil
}

type localTargetState struct {
	filters map[string]*management.Filter
	baseBPF string
	policy  LocalFilterPolicy
}

func (t *LocalTarget) candidateState(mutate func(map[string]*management.Filter)) (localTargetState, localTargetState, error) {
	t.mu.RLock()
	previous := localTargetState{filters: cloneFilterMap(t.filters), baseBPF: t.baseBPF, policy: clonePolicy(t.effectivePolicy)}
	t.mu.RUnlock()
	next := localTargetState{filters: cloneFilterMap(previous.filters), baseBPF: previous.baseBPF}
	mutate(next.filters)
	var err error
	next.policy, err = t.buildPolicy(next.baseBPF, next.filters)
	return previous, next, err
}

func (t *LocalTarget) reconcileCandidate(previous, next localTargetState) (result error) {
	t.mu.RLock()
	coordinator, bpfUpdater, appFilter := t.coordinator, t.bpfUpdater, t.appFilterFunc
	initialized := t.policyInitialized
	t.mu.RUnlock()
	equivalent := initialized && !t.publicationPending.Load() && effectivePoliciesEqual(previous.policy, next.policy)
	if equivalent && filterSlicesEqual(previous.policy.ApplicationFilters, next.policy.ApplicationFilters) {
		return nil
	}
	prepared, err := prepareLocalApplication(appFilter, next.policy)
	if err != nil {
		return err
	}
	completed := false
	defer func() {
		t.mu.Lock()
		t.pendingApplication = nil
		t.mu.Unlock()
		result = errors.Join(result, prepared.Close())
		if result != nil && (completed || prepared.published.Load()) && !sharedfilter.IsPolicyPublished(result) {
			result = &sharedfilter.PolicyPublicationError{Err: result}
		}
	}()
	t.mu.Lock()
	t.pendingApplication = prepared
	t.mu.Unlock()
	apply := func() error {
		if equivalent {
			if publisher, ok := coordinator.(LocalPreparedFilterMetadataPublisher); ok {
				t.mu.Lock()
				proposed := clonePolicy(next.policy)
				t.pendingMetadata = &proposed
				t.mu.Unlock()
				defer func() { t.mu.Lock(); t.pendingMetadata = nil; t.mu.Unlock() }()
				return publisher.PublishPreparedLocalFilterMetadata(clonePolicy(next.policy), prepared)
			}
			if !prepared.native {
				if publisher, ok := coordinator.(LocalFilterMetadataPublisher); ok {
					t.mu.Lock()
					proposed := clonePolicy(next.policy)
					t.pendingMetadata = &proposed
					t.mu.Unlock()
					defer func() { t.mu.Lock(); t.pendingMetadata = nil; t.mu.Unlock() }()
					return publisher.PublishLocalFilterMetadata(clonePolicy(next.policy))
				}
			}
			if coordinator == nil {
				return prepared.Commit()
			}
		}
		if err := validateTargetBPF(bpfUpdater, next.policy); err != nil {
			return ErrFilterInvalid
		}
		change := LocalFilterChange{Previous: clonePolicy(previous.policy), Next: clonePolicy(next.policy)}
		if owner, ok := coordinator.(LocalPreparedFilterCoordinator); ok {
			return owner.ReconcilePreparedLocalFilterChange(change, prepared)
		}
		if coordinator != nil {
			if prepared.native {
				return errors.New("local coordinator cannot publish prepared application policy")
			}
			return coordinator.ReconcileLocalFilterChange(change)
		}
		return t.applyPreparedPolicy(next.policy, bpfUpdater, prepared)
	}
	result = apply()
	if result == nil && prepared.native && !prepared.published.Load() {
		result = errors.New("local coordinator did not publish prepared application policy")
	}
	completed = result == nil
	return result
}

func (t *LocalTarget) commitCandidate(next localTargetState, confirmCapture bool) {
	t.mu.Lock()
	t.filters = cloneFilterMap(next.filters)
	t.baseBPF = next.baseBPF
	t.effectivePolicy = clonePolicy(next.policy)
	t.policyInitialized = true
	if confirmCapture && t.coordinator != nil {
		t.lastAppliedBPF = next.policy.BPFExpression
		t.hasAppliedBPF = true
	}
	t.mu.Unlock()
}

func (t *LocalTarget) buildPolicy(baseBPF string, filters map[string]*management.Filter) (LocalFilterPolicy, error) {
	raw := make([]*management.Filter, 0, len(filters))
	var central []*management.Filter
	for _, f := range filters {
		raw = append(raw, f)
		if t.centralOnlyFilters && f.Enabled && f.DistributionScope == management.FilterDistributionScope_FILTER_DISTRIBUTION_SCOPE_LOCAL_ONLY {
			if err := t.validateFilterCapability(f); err != nil {
				return LocalFilterPolicy{}, err
			}
			central = append(central, cloneFilter(f))
		}
	}
	effective, err := sharedfilter.ProjectCapturePolicy(raw, sharedfilter.CapturePolicyOptions{SourceID: t.sourceID, IncludeLocalOnly: !t.centralOnlyFilters})
	if err != nil {
		return LocalFilterPolicy{}, ErrFilterInvalid
	}
	all := append(cloneFilterSlice(effective), central...)
	var bpfFilters, ipHints, appFilters []*management.Filter
	for _, f := range effective {
		if err := t.validateFilterCapability(f); err != nil {
			return LocalFilterPolicy{}, err
		}
		switch f.Type {
		case management.FilterType_FILTER_BPF:
			bpfFilters = append(bpfFilters, f)
		case management.FilterType_FILTER_IP_ADDRESS:
			// IP is selection authority even when kernel BPF also narrows
			// capture. Userspace must retain direct matching IDs and proofs.
			appFilters = append(appFilters, f)
			if !t.applicationIPSelectors {
				ipHints = append(ipHints, f)
			}
		default:
			// Projection and the installed app's capability predicate have
			// already validated this applicable userspace family.
			appFilters = append(appFilters, f)
		}
	}
	sortFilters(all)
	sortFilters(bpfFilters)
	sortFilters(ipHints)
	sortFilters(appFilters)
	var predicate *bpfutil.Predicate
	useIPHints := len(ipHints) > 0 && len(ipHints) == len(appFilters)
	if len(bpfFilters) > 0 || useIPHints || baseBPF != "" {
		predicate = &bpfutil.Predicate{}
		if baseBPF != "" {
			predicate.All = append(predicate.All, baseBPF)
		}
		for _, filter := range bpfFilters {
			predicate.Any = append(predicate.Any, filter.Pattern)
		}
	}
	bpfExpr := t.buildBPFExpression(baseBPF, bpfFilters)
	if useIPHints {
		// IP-only selection can narrow capture, but never forms an OR branch
		// around explicit BPF. A mixed application policy needs observations
		// for its other selecting families outside the hinted addresses too.
		bpfExpr = t.buildBPFExpression(bpfExpr, ipHints)
		predicate.All = append(predicate.All, t.buildBPFExpression("", ipHints))
	}
	// Application selectors cannot widen explicit local or remote capture
	// restrictions. Auxiliary correlation only sees admitted observations.
	t.mu.RLock()
	exclusion := t.transportExclusion
	t.mu.RUnlock()
	if exclusion != "" {
		if predicate != nil {
			predicate.All = append(predicate.All, exclusion)
		}
		if bpfExpr != "" {
			bpfExpr = "(" + bpfExpr + ") and (" + exclusion + ")"
		} else {
			bpfExpr = exclusion
		}
	}
	return LocalFilterPolicy{BaseBPF: baseBPF, BPFExpression: bpfExpr, CapturePredicate: predicate, Filters: all, ApplicationFilters: appFilters}, nil
}

// SetTransportExclusion changes transport suppression independently of policy
// ownership and event producer sessions, while preserving all current filters.
func (t *LocalTarget) SetTransportExclusion(exclusion string) error {
	t.mutationMu.Lock()
	defer t.mutationMu.Unlock()
	t.mu.Lock()
	previous := t.transportExclusion
	t.transportExclusion = exclusion
	base, filters, updater := t.baseBPF, cloneFilterMap(t.filters), t.bpfUpdater
	t.mu.Unlock()
	policy, err := t.buildPolicy(base, filters)
	if err != nil {
		t.mu.Lock()
		t.transportExclusion = previous
		t.mu.Unlock()
		return err
	}
	if transport, ok := updater.(interface {
		SetTransportCapturePredicate(string, *bpfutil.Predicate) error
	}); ok {
		err = transport.SetTransportCapturePredicate(policy.BPFExpression, policy.CapturePredicate)
	} else if transport, ok := updater.(interface{ SetTransportBPFFilter(string) error }); ok {
		err = transport.SetTransportBPFFilter(policy.BPFExpression)
	} else if updater != nil {
		err = updater.SetBPFFilter(policy.BPFExpression)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil {
		t.transportExclusion = previous
		return err
	}
	t.lastAppliedBPF, t.hasAppliedBPF = policy.BPFExpression, true
	t.effectivePolicy = clonePolicy(policy)
	return nil
}

func sortFilters(filters []*management.Filter) {
	sort.Slice(filters, func(i, j int) bool { return filters[i].Id < filters[j].Id })
}

func effectivePoliciesEqual(a, b LocalFilterPolicy) bool {
	if a.BPFExpression != b.BPFExpression || !a.CapturePredicate.Equal(b.CapturePredicate) || len(a.Filters) != len(b.Filters) {
		return false
	}
	for i := range a.Filters {
		af, bf := semanticFilter(a.Filters[i]), semanticFilter(b.Filters[i])
		if !proto.Equal(af, bf) {
			return false
		}
	}
	return true
}

func semanticFilter(filter *management.Filter) *management.Filter {
	f := cloneFilter(filter)
	if f == nil {
		return nil
	}
	f.Description, f.Revision, f.TargetHunters = "", 0, nil
	if f.Radius != nil {
		for _, criterion := range f.Radius.Criteria {
			if criterion != nil {
				criterion.FilterRevision = 0
			}
		}
	}
	return f
}

func filterSlicesEqual(a, b []*management.Filter) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !proto.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

func cloneFilter(filter *management.Filter) *management.Filter {
	if filter == nil {
		return nil
	}
	return proto.Clone(filter).(*management.Filter)
}

func cloneFilterMap(filters map[string]*management.Filter) map[string]*management.Filter {
	result := make(map[string]*management.Filter, len(filters))
	for id, filter := range filters {
		result[id] = cloneFilter(filter)
	}
	return result
}

func clonePolicy(policy LocalFilterPolicy) LocalFilterPolicy {
	return LocalFilterPolicy{BaseBPF: policy.BaseBPF, BPFExpression: policy.BPFExpression, CapturePredicate: policy.CapturePredicate.Clone(),
		Filters: cloneFilterSlice(policy.Filters), ApplicationFilters: cloneFilterSlice(policy.ApplicationFilters)}
}

func cloneFilterSlice(filters []*management.Filter) []*management.Filter {
	result := make([]*management.Filter, len(filters))
	for i, filter := range filters {
		result[i] = cloneFilter(filter)
	}
	return result
}

// buildBPFExpression builds a combined BPF expression from base BPF and filters.
// Multiple filters are combined with OR logic.
// The base BPF (if any) is ANDed with the combined filter expression.
func (t *LocalTarget) buildBPFExpression(baseBPF string, filters []*management.Filter) string {
	if len(filters) == 0 {
		return baseBPF
	}

	var expressions []string

	for _, f := range filters {
		expr := t.filterToBPF(f)
		if expr != "" {
			expressions = append(expressions, expr)
		}
	}

	if len(expressions) == 0 {
		return baseBPF
	}

	// Combine filter expressions with OR
	var filterExpr string
	if len(expressions) == 1 {
		filterExpr = expressions[0]
	} else {
		// Wrap each expression in parentheses and OR them
		wrapped := make([]string, len(expressions))
		for i, e := range expressions {
			wrapped[i] = "(" + e + ")"
		}
		filterExpr = strings.Join(wrapped, " or ")
	}

	// Combine with base BPF using AND
	if baseBPF != "" {
		return "(" + baseBPF + ") and (" + filterExpr + ")"
	}

	return filterExpr
}

// filterToBPF converts a management filter to a BPF expression.
// Returns empty string for filters that cannot be converted to BPF.
func (t *LocalTarget) filterToBPF(f *management.Filter) string {
	switch f.Type {
	case management.FilterType_FILTER_BPF:
		// BPF filters are already in BPF syntax
		return f.Pattern

	case management.FilterType_FILTER_IP_ADDRESS:
		// Convert IP address to BPF host expression
		return t.ipAddressToBPF(f.Pattern)

	default:
		// Other filter types cannot be converted to BPF
		return ""
	}
}

// ipAddressToBPF converts an IP address pattern to a BPF expression.
// Supports:
//   - Single IP: "192.168.1.1" -> "host 192.168.1.1"
//   - CIDR: "192.168.1.0/24" -> "net 192.168.1.0/24"
func (t *LocalTarget) ipAddressToBPF(pattern string) string {
	if pattern == "" {
		return ""
	}

	// Check if it's a CIDR notation
	if strings.Contains(pattern, "/") {
		// Validate CIDR
		_, _, err := net.ParseCIDR(pattern)
		if err != nil {
			logger.Warn("Invalid CIDR pattern for BPF filter")
			return ""
		}
		return "net " + pattern
	}

	// Single IP address
	ip := net.ParseIP(pattern)
	if ip == nil {
		logger.Warn("Invalid IP address pattern for BPF filter")
		return ""
	}

	return "host " + pattern
}

// SetBaseBPF updates the base BPF filter.
// This triggers recompilation of the combined filter expression.
func (t *LocalTarget) SetBaseBPF(bpf string) error {
	t.mutationMu.Lock()
	defer t.mutationMu.Unlock()
	previous, next, err := t.candidateState(func(map[string]*management.Filter) {})
	if err != nil {
		return err
	}
	next.baseBPF = bpf
	next.policy, err = t.buildPolicy(next.baseBPF, next.filters)
	if err != nil {
		return err
	}
	if err := t.installCandidate(previous, next); err != nil {
		return err
	}
	return nil
}

// GetBaseBPF returns the current base BPF filter.
func (t *LocalTarget) GetBaseBPF() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.baseBPF
}

// Ensure LocalTarget implements FilterTarget.
var _ FilterTarget = (*LocalTarget)(nil)
