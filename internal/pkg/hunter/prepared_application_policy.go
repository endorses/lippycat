//go:build hunter || tap || all

package hunter

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/ahocorasick"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/endorses/lippycat/internal/pkg/hunter/filter"
	"github.com/endorses/lippycat/internal/pkg/phonematcher"
)

// preparedApplicationPolicy contains only independently owned matcher state.
// In particular it never compiles into the active accelerator's named automatons.
type preparedApplicationPolicy struct {
	mu        sync.Mutex
	owner     *ApplicationFilter
	candidate *ApplicationFilter
	retired   *gpuaccel.GPUAccelerator
	filters   []*management.Filter
	baseline  uint64
	consumed  bool
	closed    bool
	admission filtering.PreparedApplicationPolicy
}

// PrepareFiltersStateChecked builds a complete detached matcher generation.
// Legacy admission callbacks have no rollback contract and therefore cannot
// participate: their owners must supply a transactional admission participant.
func (af *ApplicationFilter) PrepareFiltersStateChecked(filters []*management.Filter, initialized bool) (filtering.PreparedApplicationPolicy, error) {
	if !initialized && len(filters) != 0 {
		return nil, errors.New("absent application policy cannot contain filters")
	}
	af.admissionMu.Lock()
	af.mu.RLock()
	if af.policyClosed {
		af.mu.RUnlock()
		af.admissionMu.Unlock()
		return nil, errors.New("application filter is closed")
	}
	if af.admissionObserver != nil {
		af.mu.RUnlock()
		af.admissionMu.Unlock()
		return nil, errors.New("application admission observer requires transactional preparation")
	}
	candidate := &ApplicationFilter{
		sourceID:             af.sourceID,
		noFilterPolicy:       af.noFilterPolicy,
		httpSelectionEnabled: af.httpSelectionEnabled,
		acMatcher:            ahocorasick.NewBufferedMatcherWithAlgorithm(af.acMatcher.GetAlgorithm()),
		phoneACMatcher:       ahocorasick.NewBufferedMatcherWithAlgorithm(af.phoneACMatcher.GetAlgorithm()),
		sipURIMatcher:        ahocorasick.NewBufferedMatcherWithAlgorithm(af.sipURIMatcher.GetAlgorithm()),
		phoneMatcher:         phonematcher.New(),
		dnsMatcher:           filter.NewDNSMatcher(),
		emailMatcher:         filter.NewEmailMatcher(),
		tlsMatcher:           filter.NewTLSMatcher(),
		enabled:              af.enabled,
	}
	if af.config != nil {
		config := *af.config
		candidate.config = &config
	}
	baseline := af.policyGeneration
	admissionPreparer := af.admissionPreparer
	af.mu.RUnlock()
	af.admissionMu.Unlock()
	if candidate.enabled {
		if candidate.config == nil {
			return nil, errors.New("enabled application accelerator has no independent configuration")
		}
		accelerator, err := gpuaccel.NewGPUAccelerator(candidate.config)
		if err != nil {
			return nil, fmt.Errorf("prepare application accelerator: %w", err)
		}
		candidate.gpuAccel = accelerator
	}
	prepared := &preparedApplicationPolicy{owner: af, candidate: candidate, baseline: baseline}
	effective, _, _, _, err := candidate.prepareFiltersLocked(filters)
	if err == nil {
		prepared.filters = effective
		err = candidate.updateFiltersStateDetached(effective, initialized)
	}
	if err != nil {
		return nil, errors.Join(err, prepared.Close())
	}
	if admissionPreparer != nil {
		prefixes, noFilters := candidate.admissionSnapshotLocked()
		prepared.admission, err = admissionPreparer(prefixes, noFilters)
		if err == nil && prepared.admission == nil {
			err = errors.New("application admission preparer returned no policy")
		}
		if err != nil {
			return nil, errors.Join(err, prepared.Close())
		}
	}
	return prepared, nil
}

// SetAdmissionPolicyPreparer installs a checked admission-policy participant.
// A failed Commit must restore previous desired selectors and report backend
// restoration failures or uncertainty. Application authority remains unchanged;
// the capture owner must keep the source fenced when backend state is uncertain.
// Close releases staging resources and never undoes a successful commit.
// Participants may query this filter, but must not reenter policy mutations.
func (af *ApplicationFilter) SetAdmissionPolicyPreparer(prepare func([]netip.Prefix, bool) (filtering.PreparedApplicationPolicy, error)) error {
	af.admissionMu.Lock()
	defer af.admissionMu.Unlock()
	af.mu.Lock()
	if af.policyClosed || (prepare != nil && af.admissionObserver != nil) {
		af.mu.Unlock()
		return errors.New("application admission preparer conflicts with current filter state")
	}
	prefixes, noFilters := af.admissionSnapshotLocked()
	af.mu.Unlock()
	if prepare != nil {
		participant, err := prepare(prefixes, noFilters)
		if err != nil {
			if participant != nil {
				err = errors.Join(err, participant.Close())
			}
			return err
		}
		if participant == nil {
			return errors.New("application admission preparer returned no policy")
		}
		if err := participant.Commit(); err != nil {
			return errors.Join(err, participant.Close())
		}
		af.mu.Lock()
		af.admissionPreparer = prepare
		af.policyGeneration++
		af.mu.Unlock()
		return participant.Close()
	}
	af.mu.Lock()
	af.admissionPreparer = nil
	af.policyGeneration++
	af.mu.Unlock()
	return nil
}

func (p *preparedApplicationPolicy) ValidateBaseline() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.consumed {
		return errors.New("prepared application policy has already been consumed")
	}
	af := p.owner
	af.admissionMu.Lock()
	defer af.admissionMu.Unlock()
	af.mu.RLock()
	defer af.mu.RUnlock()
	if af.policyClosed || af.policyGeneration != p.baseline || af.admissionObserver != nil {
		return errors.New("prepared application policy baseline changed")
	}
	return nil
}

func (p *preparedApplicationPolicy) Commit() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.consumed {
		return errors.New("prepared application policy has already been consumed")
	}
	p.consumed = true
	af := p.owner
	af.admissionMu.Lock()
	defer af.admissionMu.Unlock()
	af.mu.Lock()
	if af.policyClosed || af.policyGeneration != p.baseline || af.admissionObserver != nil {
		af.mu.Unlock()
		return errors.New("prepared application policy baseline changed")
	}
	af.mu.Unlock()
	if p.admission != nil {
		if err := p.admission.Commit(); err != nil {
			return fmt.Errorf("commit application admission policy: %w", err)
		}
	}
	af.mu.Lock()
	defer af.mu.Unlock()
	candidate := p.candidate
	p.retired = af.gpuAccel
	af.radiusFilters = candidate.radiusFilters
	af.gpuAccel = candidate.gpuAccel
	af.sipUsers = candidate.sipUsers
	af.sipURIs = candidate.sipURIs
	af.phoneNumbers = candidate.phoneNumbers
	af.ipAddresses = candidate.ipAddresses
	af.imsiFilters = candidate.imsiFilters
	af.imeiFilters = candidate.imeiFilters
	af.patterns = candidate.patterns
	af.acPatterns = candidate.acPatterns
	af.acMatcher = candidate.acMatcher
	af.phoneACPatterns = candidate.phoneACPatterns
	af.phoneACMatcher = candidate.phoneACMatcher
	af.phoneMatcher = candidate.phoneMatcher
	af.sipURIPatterns = candidate.sipURIPatterns
	af.sipURIMatcher = candidate.sipURIMatcher
	af.dnsMatcher = candidate.dnsMatcher
	af.emailMatcher = candidate.emailMatcher
	af.tlsMatcher = candidate.tlsMatcher
	af.phoneACPatternToFilterID = candidate.phoneACPatternToFilterID
	af.acPatternToFilterID = candidate.acPatternToFilterID
	af.phoneNumberToFilterID = candidate.phoneNumberToFilterID
	af.sipURIPatternToFilterID = candidate.sipURIPatternToFilterID
	af.exactIPv4 = candidate.exactIPv4
	af.exactIPv6 = candidate.exactIPv6
	af.cidrTreeV4 = candidate.cidrTreeV4
	af.cidrTreeV6 = candidate.cidrTreeV6
	af.hasCIDRFilters = candidate.hasCIDRFilters
	af.enabled = candidate.enabled
	af.gpuPhoneACBuilt = candidate.gpuPhoneACBuilt
	af.gpuACBuilt = candidate.gpuACBuilt
	af.gpuSIPURIACBuilt = candidate.gpuSIPURIACBuilt
	af.policyPublished = candidate.policyPublished
	// Lifetimes depend on uninterrupted authority at the actual commit, never
	// on a discarded candidate's random identities.
	af.updateSelectionFingerprintsLocked(p.filters)
	af.updateMailSelectionRulesLocked(p.filters)
	af.updateHTTPSelectionRulesLocked(p.filters)
	af.updateDNSSelectionRulesLocked(p.filters)
	af.updateTLSSelectionRulesLocked(p.filters)
	af.policyGeneration++
	candidate.gpuAccel = nil // ownership transferred; Close only retires old state
	p.candidate = nil
	return nil
}

func (p *preparedApplicationPolicy) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	var err error
	if p.admission != nil {
		err = p.admission.Close()
	}
	if p.candidate != nil && p.candidate.gpuAccel != nil {
		err = errors.Join(err, p.candidate.gpuAccel.Close())
	}
	if p.retired != nil {
		err = errors.Join(err, p.retired.Close())
	}
	p.candidate, p.retired, p.filters = nil, nil, nil
	p.admission = nil
	return err
}
