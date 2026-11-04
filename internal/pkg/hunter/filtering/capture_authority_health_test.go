//go:build hunter || all

package filtering

import (
	"maps"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func diagnosticLeaseManager(now time.Time) *Manager {
	m := New("edge", &recordingRestarter{}, noopDisconnectMarker{})
	m.sharedPolicy = &sharedPolicyConsumer{config: filterpolicy.Config{Owner: "li"}}
	lease := &m.sharedPolicy.lease
	lease.encoded = []byte("installed signed artifact")
	lease.snapshot = &management.PolicySnapshot{
		Revision: 4, ValidFromNs: now.Add(-time.Hour).UnixNano(), ValidUntilNs: now.Add(time.Hour).UnixNano(),
		Filters: []*management.Filter{{Id: "installed", Enabled: true}},
	}
	lease.authorizedIDs = map[string]struct{}{"installed": {}}
	lease.bootRevision, lease.lastWall, lease.deadline, lease.connected = 2, now.UnixNano(), now.Add(time.Hour), true
	return m
}

func assertAuthorityReadOnly(t *testing.T, m *Manager, now time.Time) CaptureAuthorityStatus {
	t.Helper()
	lease := &m.sharedPolicy.lease
	beforeEncoded := append([]byte(nil), lease.encoded...)
	beforeIDs := maps.Clone(lease.authorizedIDs)
	beforeSnapshot := lease.snapshot
	var snapshotCopy *management.PolicySnapshot
	if beforeSnapshot != nil {
		snapshotCopy = proto.Clone(beforeSnapshot).(*management.PolicySnapshot)
	}
	beforeBoot, beforeWall, beforeDeadline, beforeConnected, beforeFault := lease.bootRevision, lease.lastWall, lease.deadline, lease.connected, lease.fault
	status := m.CaptureAuthorityStatus(now)
	for range 3 {
		require.Equal(t, status, m.CaptureAuthorityStatus(now))
	}
	require.Equal(t, beforeEncoded, lease.encoded)
	require.Equal(t, beforeIDs, lease.authorizedIDs)
	require.Same(t, beforeSnapshot, lease.snapshot)
	require.True(t, proto.Equal(snapshotCopy, lease.snapshot))
	require.Equal(t, beforeBoot, lease.bootRevision)
	require.Equal(t, beforeWall, lease.lastWall)
	require.Equal(t, beforeDeadline, lease.deadline)
	require.Equal(t, beforeConnected, lease.connected)
	require.Equal(t, beforeFault, lease.fault)
	return status
}

func TestCaptureAuthorityDiagnosticsShareAdmissionEligibilityWithoutMutation(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name, reason string
		allowed      bool
		change       func(*capturePolicyLease)
	}{
		{"allowed filter", "allowed", true, func(*capturePolicyLease) {}},
		{"missing policy", "awaiting_policy", false, func(l *capturePolicyLease) { l.snapshot = nil }},
		{"sticky fault", "authority_fault", false, func(l *capturePolicyLease) { l.fault = true }},
		{"wall rollback", "clock_regression", false, func(l *capturePolicyLease) { l.lastWall++ }},
		{"not yet valid policy", "outside_validity", false, func(l *capturePolicyLease) { l.snapshot.ValidFromNs = now.Add(time.Nanosecond).UnixNano() }},
		{"policy expires now", "outside_validity", false, func(l *capturePolicyLease) { l.snapshot.ValidUntilNs = now.UnixNano() }},
		{"monotonic deadline expires now", "lease_expired", false, func(l *capturePolicyLease) { l.deadline = now }},
		{"online policy disconnected", "disconnected", false, func(l *capturePolicyLease) { l.connected = false }},
		{"explicit offline permission", "allowed", true, func(l *capturePolicyLease) { l.connected = false; l.snapshot.AllowOfflineCapture = true }},
		{"disabled filter", "no_applicable_authority", false, func(l *capturePolicyLease) { l.snapshot.Filters[0].Enabled = false }},
		{"other hunter filter", "no_applicable_authority", false, func(l *capturePolicyLease) { l.snapshot.Filters[0].TargetHunters = []string{"other"} }},
		{"valid grant", "allowed", true, func(l *capturePolicyLease) {
			l.snapshot.Filters = nil
			l.snapshot.SelectionGrants = []*management.CaptureSelectionGrant{{NotBeforeNs: now.UnixNano(), ExpiresAtNs: now.Add(time.Second).UnixNano(), Scopes: []*management.CaptureSelectionScope{{HunterId: "edge"}}}}
		}},
		{"expired grant", "no_applicable_authority", false, func(l *capturePolicyLease) {
			l.snapshot.Filters = nil
			l.snapshot.SelectionGrants = []*management.CaptureSelectionGrant{{NotBeforeNs: now.Add(-time.Second).UnixNano(), ExpiresAtNs: now.UnixNano(), Scopes: []*management.CaptureSelectionScope{{HunterId: "edge"}}}}
		}},
		{"future grant", "no_applicable_authority", false, func(l *capturePolicyLease) {
			l.snapshot.Filters = nil
			l.snapshot.SelectionGrants = []*management.CaptureSelectionGrant{{NotBeforeNs: now.Add(time.Nanosecond).UnixNano(), ExpiresAtNs: now.Add(time.Second).UnixNano(), Scopes: []*management.CaptureSelectionScope{{HunterId: "edge"}}}}
		}},
		{"other hunter grant", "no_applicable_authority", false, func(l *capturePolicyLease) {
			l.snapshot.Filters = nil
			l.snapshot.SelectionGrants = []*management.CaptureSelectionGrant{{NotBeforeNs: now.UnixNano(), ExpiresAtNs: now.Add(time.Second).UnixNano(), Scopes: []*management.CaptureSelectionScope{{HunterId: "other"}}}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := diagnosticLeaseManager(now)
			tc.change(&m.sharedPolicy.lease)
			status := assertAuthorityReadOnly(t, m, now)
			require.True(t, status.Required)
			require.Equal(t, tc.allowed, status.Allowed)
			require.Equal(t, tc.reason, status.Reason)
			require.Equal(t, status.Allowed, m.CaptureAllowed(now), "diagnostics use the exact admission eligibility rules")
		})
	}
}

func TestCaptureAuthorityReadsCannotRenewOrLatchClockFault(t *testing.T) {
	now := time.Now()
	m := diagnosticLeaseManager(now)
	require.False(t, assertAuthorityReadOnly(t, m, now.Add(-time.Nanosecond)).Allowed)
	require.False(t, m.sharedPolicy.lease.fault, "health must not latch admission's rollback fault")
	require.True(t, m.CaptureAllowed(now), "a pure diagnostic rollback observation does not poison later admission")
	require.False(t, assertAuthorityReadOnly(t, m, now.Add(2*time.Hour)).Allowed)
	require.Equal(t, now.Add(time.Hour), m.sharedPolicy.lease.deadline, "polling cannot extend the installed lease")
	require.Equal(t, now.UnixNano(), m.sharedPolicy.lease.lastWall)
	require.True(t, m.CaptureAllowed(now.Add(time.Second)))
	require.False(t, m.CaptureAllowed(now), "admission still latches real rollback")
	require.Equal(t, "authority_fault", assertAuthorityReadOnly(t, m, now.Add(2*time.Second)).Reason)
}

func TestCaptureAuthorityPureStatusOrdinaryAndSignedRenewal(t *testing.T) {
	ordinary := New("edge", &recordingRestarter{}, noopDisconnectMarker{})
	require.Equal(t, CaptureAuthorityStatus{Allowed: true, Reason: "not_required"}, ordinary.CaptureAuthorityStatus(time.Time{}))
	ordinary.sharedPolicy = &sharedPolicyConsumer{config: filterpolicy.Config{Owner: "shared"}}
	require.True(t, ordinary.CaptureAuthorityStatus(time.Now()).Allowed)
	f := newCaptureLeaseFixture(t)
	f.install(t, f.sign(t, 1, false))
	require.True(t, f.manager.CaptureAuthorityStatus(time.Now()).Allowed)
	f.manager.PolicyDisconnected()
	require.Equal(t, "disconnected", f.manager.CaptureAuthorityStatus(time.Now()).Reason)
	f.manager.capturePolicyConnected()
	lease := &f.manager.sharedPolicy.lease
	lease.mu.Lock()
	lease.deadline = time.Now().Add(-time.Second)
	lease.mu.Unlock()
	require.Equal(t, "lease_expired", f.manager.CaptureAuthorityStatus(time.Now()).Reason)
	f.install(t, f.sign(t, 2, false))
	require.True(t, f.manager.CaptureAuthorityStatus(time.Now()).Allowed, "only a real installed signed renewal restores the expired lease")
}
