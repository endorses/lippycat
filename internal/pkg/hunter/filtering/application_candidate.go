//go:build hunter || all

package filtering

import (
	"errors"

	"github.com/endorses/lippycat/api/gen/management"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
)

func (m *Manager) prepareApplicationCandidate(filters []*management.Filter) (sharedfilter.PreparedApplicationPolicy, error) {
	m.mu.RLock()
	updater := m.appFilterUpdater
	m.mu.RUnlock()
	return prepareApplication(updater, filters)
}

// prepareApplication keeps construction outside producer boundaries. Legacy
// updaters retain their checked validation/update contract; an error from a
// prepared updater must never fall back to the legacy publication path.
func prepareApplication(updater ApplicationFilterUpdater, filters []*management.Filter) (sharedfilter.PreparedApplicationPolicy, error) {
	if preparer, ok := updater.(interface {
		PrepareFiltersStateChecked([]*management.Filter, bool) (sharedfilter.PreparedApplicationPolicy, error)
	}); ok {
		prepared, err := preparer.PrepareFiltersStateChecked(cloneFilters(filters), true)
		if err != nil {
			if prepared != nil {
				err = errors.Join(err, prepared.Close())
			}
			return nil, err
		}
		if prepared == nil {
			return nil, errors.New("application policy preparation returned no candidate")
		}
		if baseline, ok := prepared.(sharedfilter.PreparedApplicationPolicyBaseline); ok {
			if err := baseline.ValidateBaseline(); err != nil {
				return nil, errors.Join(err, prepared.Close())
			}
		}
		return prepared, nil
	}
	if err := validateApplication(updater, filters); err != nil {
		return nil, err
	}
	return &legacyPreparedApplicationPolicy{updater: updater, filters: cloneFilters(filters)}, nil
}

type legacyPreparedApplicationPolicy struct {
	updater  ApplicationFilterUpdater
	filters  []*management.Filter
	consumed bool
	closed   bool
}

func (p *legacyPreparedApplicationPolicy) Commit() error {
	if p.consumed || p.closed {
		return errors.New("legacy application policy candidate already consumed")
	}
	p.consumed = true
	return updateApplication(p.updater, p.filters)
}

func (p *legacyPreparedApplicationPolicy) Close() error {
	p.closed = true
	p.filters = nil
	return nil
}
