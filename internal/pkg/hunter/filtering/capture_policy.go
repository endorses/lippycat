//go:build hunter || all

package filtering

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"google.golang.org/protobuf/proto"
)

type captureSnapshotCoordinator interface {
	ApplyCaptureSnapshot([]byte, func() error) error
}

type capturePolicyLease struct {
	mu                sync.Mutex
	encoded           []byte
	snapshot          *management.PolicySnapshot
	authorizedIDs     map[string]struct{}
	bootRevision      uint64
	lastWall          int64
	deadline          time.Time
	connected         bool
	fault             bool
	installationFault bool // source/producer reconciliation, not a clock/authority fault
}

func (m *Manager) CapturePolicyStorageKeyring() *securestore.Keyring {
	if m.sharedPolicy == nil {
		return nil
	}
	return m.sharedPolicy.state.Keyring()
}

func (m *Manager) PolicyRevision() uint64 {
	if m.sharedPolicy == nil {
		return 0
	}
	return m.sharedPolicy.state.Revision()
}

// EffectiveCapturePolicyRevision reads installed policy, not durable State
// ordering. Capture callbacks may hold the producer boundary while State.Accept
// waits to install a replacement, so they must not reenter State.Revision.
func (m *Manager) EffectiveCapturePolicyRevision() uint64 {
	if m.sharedPolicy == nil {
		return 0
	}
	lease := &m.sharedPolicy.lease
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.snapshot == nil || lease.fault || lease.installationFault {
		return 0
	}
	return lease.snapshot.Revision
}

func (m *Manager) EffectiveCapturePolicy() []byte {
	if m.sharedPolicy == nil {
		return nil
	}
	lease := &m.sharedPolicy.lease
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.fault || lease.installationFault {
		return nil
	}
	return append([]byte(nil), lease.encoded...)
}

// CaptureAuthorityStatus is a detached diagnostic snapshot. Allowed reports
// current eligibility, not a new grant or a renewal. Reason contains only a
// fixed local diagnostic code, never signed policy bytes or source identities.
type CaptureAuthorityStatus struct {
	Required bool
	Allowed  bool
	Reason   string
}

// CaptureAuthorityStatus observes the installed lease without advancing its
// wall-clock watermark, latching a clock fault, renewing its monotonic deadline,
// or changing selection ownership. Admission and verified policy installation
// retain ownership of those writes.
func (m *Manager) CaptureAuthorityStatus(now time.Time) CaptureAuthorityStatus {
	if m.publicationPending.Load() {
		return CaptureAuthorityStatus{Required: m.sharedPolicy != nil && m.sharedPolicy.config.Owner == "li", Reason: "policy_installation_pending"}
	}
	if m.sharedPolicy == nil || m.sharedPolicy.config.Owner != "li" {
		return CaptureAuthorityStatus{Allowed: true, Reason: "not_required"}
	}
	lease := &m.sharedPolicy.lease
	lease.mu.Lock()
	defer lease.mu.Unlock()
	return evaluateCaptureAuthority(lease, m.hunterID, now)
}

// CaptureAllowed applies only to explicitly selected LI-owned policy. Normal
// local/shared capture has no interception lease requirement, but incomplete
// publication blocks every mode. Admission
// advances the wall watermark and makes observed clock rollback sticky.
func (m *Manager) CaptureAllowed(now time.Time) bool {
	if m.publicationPending.Load() {
		return false
	}
	if m.sharedPolicy == nil || m.sharedPolicy.config.Owner != "li" {
		return true
	}
	lease := &m.sharedPolicy.lease
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.snapshot == nil || lease.fault || lease.installationFault {
		return false
	}
	wall := now.UnixNano()
	if wall < lease.lastWall {
		lease.fault = true
		return false
	}
	lease.lastWall = wall
	return evaluateCaptureAuthority(lease, m.hunterID, now).Allowed
}

// The caller holds lease.mu. This shared evaluation is deliberately read-only.
func evaluateCaptureAuthority(lease *capturePolicyLease, hunterID string, now time.Time) CaptureAuthorityStatus {
	blocked := func(reason string) CaptureAuthorityStatus {
		return CaptureAuthorityStatus{Required: true, Reason: reason}
	}
	if lease.snapshot == nil {
		return blocked("awaiting_policy")
	}
	if lease.fault {
		return blocked("authority_fault")
	}
	if lease.installationFault {
		return blocked("policy_installation_pending")
	}
	wall := now.UnixNano()
	if wall < lease.lastWall {
		return blocked("clock_regression")
	}
	policy := lease.snapshot
	hasApplicableFilter := false
	for _, filter := range policy.Filters {
		if filter == nil || !filter.Enabled {
			continue
		}
		if len(filter.TargetHunters) == 0 {
			hasApplicableFilter = true
			break
		}
		for _, source := range filter.TargetHunters {
			if source == hunterID {
				hasApplicableFilter = true
				break
			}
		}
	}
	if !hasApplicableFilter {
		for _, grant := range policy.SelectionGrants {
			if grant == nil || wall < grant.NotBeforeNs || wall >= grant.ExpiresAtNs {
				continue
			}
			for _, scope := range grant.Scopes {
				if scope != nil && scope.HunterId == hunterID {
					hasApplicableFilter = true
					break
				}
			}
		}
	}
	if !hasApplicableFilter {
		return blocked("no_applicable_authority")
	}
	if wall < policy.ValidFromNs || wall >= policy.ValidUntilNs {
		return blocked("outside_validity")
	}
	if !now.Before(lease.deadline) {
		return blocked("lease_expired")
	}
	if !lease.connected && !policy.AllowOfflineCapture {
		return blocked("disconnected")
	}
	return CaptureAuthorityStatus{Required: true, Allowed: true, Reason: "allowed"}
}

func (m *Manager) PolicyDisconnected() {
	if m.sharedPolicy == nil {
		return
	}
	lease := &m.sharedPolicy.lease
	lease.mu.Lock()
	lease.connected = false
	lease.mu.Unlock()
}

func (m *Manager) checkCaptureSnapshot(snapshot *management.PolicySnapshot, remote bool) error {
	if m.sharedPolicy.config.Owner != "li" {
		return nil
	}
	lease := &m.sharedPolicy.lease
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if snapshot == nil || snapshot.ValidUntilNs <= snapshot.ValidFromNs || snapshot.ValidFromNs <= 0 || len(snapshot.CaptureAuthority) == 0 {
		return errors.New("LI-owned capture policy requires authenticated finite validity and authority")
	}
	if remote && lease.snapshot == nil && snapshot.Revision <= lease.bootRevision {
		return errors.New("LI capture restart requires a fresh authority revision; cached policy cannot renew capture")
	}
	if !remote && lease.snapshot == nil {
		return errors.New("LI-owned capture cannot start from cached/local policy")
	}
	now := time.Now().UnixNano()
	if lease.snapshot != nil && snapshot.Revision <= lease.snapshot.Revision && now < lease.lastWall {
		lease.fault = true
	}
	if now < snapshot.ValidFromNs || now >= snapshot.ValidUntilNs {
		return errors.New("LI-owned capture policy is outside its signed validity interval")
	}
	allowed := false
	for _, source := range snapshot.SourceIds {
		allowed = allowed || source == m.hunterID
	}
	if !allowed {
		return fmt.Errorf("LI-owned capture policy excludes this source")
	}
	if lease.fault && lease.snapshot != nil && snapshot.Revision <= lease.snapshot.Revision {
		return errors.New("clock rollback requires a fresh signed capture revision")
	}
	if lease.snapshot != nil && snapshot.Revision == lease.snapshot.Revision && !lease.deadline.IsZero() && !time.Now().Before(lease.deadline) {
		return errors.New("expired capture lease requires a fresh signed capture revision")
	}
	return nil
}

// A verified revocation is policy, not a transport failure. Persist its higher
// watermark and revoke the old offline lease even when this source is excluded.
func (m *Manager) checkAndAccountCaptureSnapshot(signed *management.SignedPolicySnapshot) error {
	if err := m.sharedPolicy.state.Check(signed); err != nil {
		return err
	}
	err := m.checkCaptureSnapshot(signed.Snapshot, true)
	if err == nil {
		// State.Accept persists before invoking its installation callback. Check
		// installable policy before durable acceptance, but never make withdrawal
		// of LI authority depend on compiling rules this source cannot use.
		_, err = m.sharedFilters(signed.Snapshot)
		return err
	}
	if m.sharedPolicy.config.Owner != "li" {
		return err
	}
	accountErr := m.sharedPolicy.state.Accept(signed, func(_ *management.PolicySnapshot) error {
		lease := &m.sharedPolicy.lease
		lease.mu.Lock()
		lease.fault = true
		lease.encoded = nil
		lease.snapshot = proto.Clone(signed.Snapshot).(*management.PolicySnapshot)
		lease.mu.Unlock()
		if capture, ok := m.captureRestarter.(interface{ Quiesce(context.Context) error }); ok {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return capture.Quiesce(ctx)
		}
		return nil
	})
	return errors.Join(err, accountErr)
}

func (m *Manager) installCaptureSnapshot(signed *management.SignedPolicySnapshot, filters []*management.Filter) error {
	return m.installCaptureSnapshotWithHistoricalReplay(signed, filters, nil)
}

func (m *Manager) installCaptureSnapshotWithHistoricalReplay(signed *management.SignedPolicySnapshot, filters []*management.Filter, startReplay func() error) (err error) {
	desired, filters, err := m.candidate(filters)
	if err != nil {
		return err
	}
	prepared, err := m.prepareApplicationCandidate(filters)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, prepared.Close()) }()
	return m.installPreparedCaptureSnapshot(signed, desired, filters, startReplay, prepared)
}

func (m *Manager) installPreparedCaptureSnapshot(signed *management.SignedPolicySnapshot, desired, filters []*management.Filter, startReplay func() error, prepared sharedfilter.PreparedApplicationPolicy) error {
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return err
	}
	var installOnce sync.Once
	var installErr error
	published := false
	installation := func(noConsumer bool) func() error {
		return func() error {
			installOnce.Do(func() {
				m.applyMu.Lock()
				defer m.applyMu.Unlock()
				m.mu.RLock()
				previous := cloneFilters(m.filters)
				initialized := m.initialApplied
				m.mu.RUnlock()
				unchanged := filtersEqual(previous, filters)
				retryCapture := unchanged && initialized && m.publicationPending.Load()
				changed := !unchanged || retryCapture
				if active, ok := m.captureRestarter.(interface{ CaptureActive() bool }); ok {
					changed = changed || !active.CaptureActive()
				}
				publishPolicyState := func() error {
					if !retryCapture {
						if err := prepared.Commit(); err != nil {
							return err
						}
					}
					m.publicationPending.Store(true)
					m.mu.Lock()
					m.filters = cloneFilters(filters)
					m.desiredFilters = cloneFilters(desired)
					m.pendingInitial = nil
					m.hasPendingInitial = false
					m.initialApplied = true
					m.mu.Unlock()
					published = true
					lease := &m.sharedPolicy.lease
					lease.mu.Lock()
					now := time.Now()
					deadline := now.Add(time.Duration(signed.Snapshot.ValidUntilNs - now.UnixNano()))
					if lease.snapshot != nil && signed.Snapshot.Revision == lease.snapshot.Revision && !lease.deadline.IsZero() && lease.deadline.Before(deadline) {
						// Installation retry is not credential renewal. A wall-clock
						// adjustment must not extend an already accepted monotonic lease.
						deadline = lease.deadline
					}
					lease.encoded = append([]byte(nil), encoded...)
					lease.snapshot = proto.Clone(signed.Snapshot).(*management.PolicySnapshot)
					lease.authorizedIDs = make(map[string]struct{}, len(filters))
					for _, filter := range filters {
						lease.authorizedIDs[filter.Id] = struct{}{}
					}
					lease.lastWall = now.UnixNano()
					lease.deadline = deadline
					lease.fault = false
					lease.installationFault = false
					lease.mu.Unlock()
					return nil
				}
				var publishOnce sync.Once
				var publishErr error
				publishPolicy := func() error {
					publishOnce.Do(func() { publishErr = publishPolicyState() })
					return publishErr
				}
				if publisher, ok := m.captureRestarter.(interface {
					PublishInitialCapturePolicy([]*management.Filter, func() error) error
				}); ok && noConsumer {
					installErr = publisher.PublishInitialCapturePolicy(cloneFilters(filters), publishPolicy)
				} else if !changed && initialized {
					installErr = publishPolicy()
				} else if publisher, ok := m.captureRestarter.(interface {
					PublishCapturePolicy([]*management.Filter, func() error) error
				}); ok {
					installErr = publisher.PublishCapturePolicy(cloneFilters(filters), publishPolicy)
				} else {
					// Legacy sources do not expose a publication boundary. Once the
					// matcher is published, a later restart error is never rollback.
					if initialized {
						installErr = publishPolicy()
					}
					if installErr == nil {
						installErr = m.captureRestarter.Restart(cloneFilters(filters))
					}
					if installErr == nil && !initialized {
						installErr = publishPolicy()
					}
				}
				if publishErr != nil && !errors.Is(installErr, publishErr) {
					installErr = errors.Join(installErr, publishErr)
				}
				if published {
					installErr = errors.Join(installErr, prepared.Close())
				}
				if installErr == nil && !published {
					installErr = errors.New("capture policy owner did not publish candidate")
				}
				if installErr == nil && published {
					m.publicationPending.Store(false)
				} else if installErr != nil && published {
					installErr = &sharedfilter.PolicyPublicationError{Err: installErr}
				}
			})
			return installErr
		}
	}
	initialApply, apply := installation(true), installation(false)
	m.mu.RLock()
	coordinator := m.policyCoordinator
	initial := !m.initialApplied
	m.mu.RUnlock()
	startupBoundary := initial
	if startup, ok := coordinator.(interface{ RequiresInitialPolicyBoundary() bool }); ok {
		startupBoundary = startupBoundary || startup.RequiresInitialPolicyBoundary()
	}
	if owner, ok := coordinator.(interface {
		ApplyInitialCaptureSnapshot([]byte, func() error, func() error) error
	}); ok && startupBoundary {
		err = owner.ApplyInitialCaptureSnapshot(encoded, initialApply, apply)
	} else if initial {
		if owner, ok := coordinator.(captureSnapshotCoordinator); ok {
			err = owner.ApplyCaptureSnapshot(encoded, initialApply)
		} else {
			err = initialApply()
		}
	} else if scoped, ok := coordinator.(interface {
		ApplyCaptureSnapshotWithHistoricalReplay([]byte, func() error, func() error) error
	}); ok && startReplay != nil {
		err = scoped.ApplyCaptureSnapshotWithHistoricalReplay(encoded, apply, startReplay)
	} else if owner, ok := coordinator.(captureSnapshotCoordinator); ok {
		err = owner.ApplyCaptureSnapshot(encoded, apply)
	} else {
		err = apply()
	}
	if err == nil {
		err = installErr
	}
	if err == nil && !published {
		err = errors.New("capture policy coordinator did not install candidate")
	}
	if err != nil && published {
		m.publicationPending.Store(true)
		if !sharedfilter.IsPolicyPublished(err) {
			err = &sharedfilter.PolicyPublicationError{Err: err}
		}
	}
	return err
}

func (m *Manager) capturePolicyConnected() {
	if m.sharedPolicy == nil {
		return
	}
	lease := &m.sharedPolicy.lease
	lease.mu.Lock()
	lease.connected = true
	lease.mu.Unlock()
}

// QuiesceExpiredPolicy stops device reads while control remains available for a
// fresh signed policy. The producer separately gates every packet immediately.
func (m *Manager) QuiesceExpiredPolicy(ctx context.Context) error {
	if m.CaptureAllowed(time.Now()) {
		return nil
	}
	if capture, ok := m.captureRestarter.(interface{ Quiesce(context.Context) error }); ok {
		return capture.Quiesce(ctx)
	}
	return nil
}

// CaptureSelectionAllowed validates every claimed ID against the currently
// installed verified source policy. It never enters durable policy State locks.
func (m *Manager) CaptureSelectionAllowed(ids []string) bool {
	if m.publicationPending.Load() {
		return false
	}
	if m.sharedPolicy == nil || m.sharedPolicy.config.Owner != "li" {
		return true
	}
	lease := &m.sharedPolicy.lease
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if lease.snapshot == nil || lease.fault || lease.installationFault || len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		if _, ok := lease.authorizedIDs[id]; !ok {
			return false
		}
	}
	return true
}
func (m *Manager) captureSelectionIndex(snapshot *management.PolicySnapshot) map[string]struct{} {
	ids := make(map[string]struct{})
	if snapshot == nil {
		return ids
	}
	filters, err := m.sharedFilters(snapshot)
	if err != nil {
		return ids
	}
	for _, filter := range filters {
		ids[filter.Id] = struct{}{}
	}
	return ids
}
