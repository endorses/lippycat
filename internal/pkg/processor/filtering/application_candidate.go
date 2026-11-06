package filtering

import (
	"errors"
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/api/gen/management"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
)

// LocalPreparedFilterCoordinator consumes the target-owned candidate at its
// application publication point, without rebuilding matchers inside a boundary.
type LocalPreparedFilterCoordinator interface {
	ReconcilePreparedLocalFilterChange(LocalFilterChange, sharedfilter.PreparedApplicationPolicy) error
}

type LocalPreparedFilterMetadataPublisher interface {
	PublishPreparedLocalFilterMetadata(LocalFilterPolicy, sharedfilter.PreparedApplicationPolicy) error
}

type localPreparedApplicationPolicy struct {
	policy    LocalFilterPolicy
	token     sharedfilter.PreparedApplicationPolicy
	native    bool
	published atomic.Bool
}

func (p *localPreparedApplicationPolicy) Commit() error {
	err := p.token.Commit()
	if err == nil || sharedfilter.IsPolicyPublished(err) {
		p.published.Store(true)
	}
	return err
}
func (p *localPreparedApplicationPolicy) Close() error { return p.token.Close() }
func (p *localPreparedApplicationPolicy) ValidateBaseline() error {
	if baseline, ok := p.token.(sharedfilter.PreparedApplicationPolicyBaseline); ok {
		return baseline.ValidateBaseline()
	}
	return nil
}

func prepareLocalApplication(app AppFilterUpdater, policy LocalFilterPolicy) (*localPreparedApplicationPolicy, error) {
	prepared := &localPreparedApplicationPolicy{policy: clonePolicy(policy)}
	if factory, ok := app.(interface {
		PrepareFiltersStateChecked([]*management.Filter, bool) (sharedfilter.PreparedApplicationPolicy, error)
	}); ok {
		prepared.native = true
		token, err := factory.PrepareFiltersStateChecked(cloneFilterSlice(policy.ApplicationFilters), true)
		if err != nil {
			if token != nil {
				err = errors.Join(err, token.Close())
			}
			return nil, err
		}
		if token == nil {
			return nil, errors.New("local application preparation returned no candidate")
		}
		prepared.token = token
	} else {
		if validator, ok := app.(interface {
			ValidateFiltersChecked([]*management.Filter) error
		}); ok {
			if err := validator.ValidateFiltersChecked(cloneFilterSlice(policy.ApplicationFilters)); err != nil {
				return nil, err
			}
		}
		prepared.token = &legacyLocalApplicationPolicy{app: app, filters: cloneFilterSlice(policy.ApplicationFilters)}
	}
	if err := prepared.ValidateBaseline(); err != nil {
		return nil, errors.Join(err, prepared.Close())
	}
	return prepared, nil
}

type legacyLocalApplicationPolicy struct {
	mu               sync.Mutex
	app              AppFilterUpdater
	filters          []*management.Filter
	consumed, closed bool
}

func (p *legacyLocalApplicationPolicy) Commit() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.consumed {
		return errors.New("legacy local application candidate already consumed")
	}
	p.consumed = true
	return updateApplicationPolicy(p.app, p.filters)
}
func (p *legacyLocalApplicationPolicy) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	p.filters = nil
	return nil
}

func sameLocalPolicy(left, right LocalFilterPolicy) bool {
	return left.BaseBPF == right.BaseBPF && left.BPFExpression == right.BPFExpression && filterSlicesEqual(left.Filters, right.Filters) && filterSlicesEqual(left.ApplicationFilters, right.ApplicationFilters)
}

// ApplyPreparedApplicationPolicy only accepts the candidate owned by the current
// target mutation. The coordinator cannot substitute unrelated matcher authority.
func (t *LocalTarget) ApplyPreparedApplicationPolicy(policy LocalFilterPolicy, token sharedfilter.PreparedApplicationPolicy) error {
	prepared, ok := token.(*localPreparedApplicationPolicy)
	t.mu.RLock()
	owned := ok && prepared != nil && t.pendingApplication == prepared && sameLocalPolicy(prepared.policy, policy)
	t.mu.RUnlock()
	if !owned {
		return errors.New("local prepared application publication is not target-owned")
	}
	if err := prepared.ValidateBaseline(); err != nil {
		return err
	}
	return prepared.Commit()
}

func (t *LocalTarget) ApplyPreparedEquivalentApplicationPolicy(policy LocalFilterPolicy, token sharedfilter.PreparedApplicationPolicy) error {
	if _, err := t.validateEquivalentApplicationPolicy(policy); err != nil {
		return err
	}
	return t.ApplyPreparedApplicationPolicy(policy, token)
}

type localPolicyApplicationError struct {
	message string
	cause   error
}

func (e *localPolicyApplicationError) Error() string { return e.message }
func (e *localPolicyApplicationError) Unwrap() error { return e.cause }

// PolicyPublicationPending is safe for packet admission while the target's
// mutation is waiting for its consumer drain; it must never acquire target locks.
func (t *LocalTarget) PolicyPublicationPending() bool { return t.publicationPending.Load() }

func (t *LocalTarget) installCandidate(previous, next localTargetState) error {
	t.mu.RLock()
	confirmedBPF, hasConfirmedBPF := t.lastAppliedBPF, t.hasAppliedBPF
	t.mu.RUnlock()
	err := t.reconcileCandidate(previous, next)
	if err == nil {
		t.commitCandidate(next, true)
		t.publicationPending.Store(false)
	} else {
		if sharedfilter.IsPolicyPublished(err) {
			t.commitCandidate(next, false)
			t.publicationPending.Store(true)
		}
		// A failed policy transition never confirms a replacement capture policy,
		// even when a direct legacy updater changed some backend state before failing.
		t.mu.Lock()
		t.lastAppliedBPF, t.hasAppliedBPF = confirmedBPF, hasConfirmedBPF
		t.mu.Unlock()
	}
	return err
}
