//go:build hunter || all

package filtering

import (
	"errors"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func effectiveRule(id string) *management.Filter {
	return &management.Filter{Id: id, Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice"}
}

func TestManagerUsesOneDetachedEffectivePolicyAcrossInitialSnapshotAndUpdates(t *testing.T) {
	restart := &recordingRestarter{}
	updater := &recordingApplicationUpdater{}
	m := New("hunter", restart, noopDisconnectMarker{})
	m.SetApplicationFilterUpdater(updater)
	active := effectiveRule("active")
	disabled := effectiveRule("disabled")
	disabled.Enabled = false
	other := effectiveRule("other")
	other.TargetHunters = []string{"hunt*"}
	local := effectiveRule("local")
	local.DistributionScope = management.FilterDistributionScope_FILTER_DISTRIBUTION_SCOPE_LOCAL_ONLY
	require.NoError(t, m.SetInitialFilters([]*management.Filter{active, disabled, other, local}))
	require.Equal(t, 1, m.GetFilterCount())
	require.Equal(t, []*management.Filter{active}, updater.filters[0])
	active.Pattern = "mutated input"
	got := m.GetFilters()
	got[0].Pattern = "mutated output"
	require.Equal(t, "alice", m.GetFilters()[0].Pattern)
	next := effectiveRule("active")
	next.TargetHunters = []string{"someone-else"}
	m.handleUpdate(&management.FilterUpdate{UpdateType: management.FilterUpdateType_UPDATE_MODIFY, Filter: next})
	require.Zero(t, m.GetFilterCount())
	require.Empty(t, updater.filters[len(updater.filters)-1])
	// Desired entries excluded from matching remain available to a later change.
	enabled := proto.Clone(disabled).(*management.Filter)
	enabled.Enabled = true
	m.handleUpdate(&management.FilterUpdate{UpdateType: management.FilterUpdateType_UPDATE_MODIFY, Filter: enabled})
	require.Equal(t, []*management.Filter{enabled}, m.GetFilters())
	m.handleUpdate(&management.FilterUpdate{Snapshot: true, Filters: []*management.Filter{disabled, other}})
	require.Zero(t, m.GetFilterCount())
	require.Len(t, m.desiredFilters, 2)
}

func TestManagerRejectsInvalidCandidatesBeforePublishingAnyConsumer(t *testing.T) {
	restart := &recordingRestarter{}
	updater := &recordingApplicationUpdater{}
	m := New("hunter", restart, noopDisconnectMarker{})
	m.SetApplicationFilterUpdater(updater)
	old := effectiveRule("old")
	require.NoError(t, m.SetInitialFilters([]*management.Filter{old}))
	conflict := effectiveRule("duplicate")
	different := proto.Clone(conflict).(*management.Filter)
	different.Pattern = "bob"
	unsupported := effectiveRule("unsupported")
	unsupported.Type = management.FilterType_FILTER_HTTP_HOST
	malformed := effectiveRule("malformed")
	malformed.Type = management.FilterType_FILTER_IP_ADDRESS
	malformed.Pattern = "invalid"
	for _, bad := range [][]*management.Filter{{nil}, {conflict, different}, {unsupported}, {malformed}} {
		require.Error(t, m.SetInitialFilters(bad))
		m.handleUpdate(&management.FilterUpdate{Snapshot: true, Filters: bad})
		require.Equal(t, []*management.Filter{old}, m.GetFilters())
		require.Equal(t, 1, updater.calls)
		require.Zero(t, restart.calls)
	}
	// Identical definitions are a single active identity.
	m.handleUpdate(&management.FilterUpdate{Snapshot: true, Filters: []*management.Filter{old, proto.Clone(old).(*management.Filter)}})
	require.Equal(t, 1, m.GetFilterCount())
	require.Equal(t, 1, updater.calls)
}

type checkedApplicationUpdater struct {
	recordingApplicationUpdater
	failure error
}

func (u *checkedApplicationUpdater) UpdateFiltersChecked(filters []*management.Filter) error {
	if u.failure != nil {
		return u.failure
	}
	u.UpdateFilters(filters)
	return nil
}
func (*checkedApplicationUpdater) SupportsFilterType(kind management.FilterType) bool {
	return kind == management.FilterType_FILTER_SIP_USER || kind == management.FilterType_FILTER_BPF
}

func TestManagerCheckedUpdaterRejectsWithoutCaptureOrManagerMutation(t *testing.T) {
	restart := &recordingRestarter{}
	updater := &checkedApplicationUpdater{}
	m := New("hunter", restart, noopDisconnectMarker{})
	m.SetApplicationFilterUpdater(updater)
	old := effectiveRule("old")
	require.NoError(t, m.SetInitialFilters([]*management.Filter{old}))
	updater.failure = errors.New("candidate compilation failed")
	next := effectiveRule("next")
	next.Type = management.FilterType_FILTER_BPF
	next.Pattern = "udp"
	require.Error(t, m.SetInitialFilters([]*management.Filter{next}))
	require.Equal(t, []*management.Filter{old}, m.GetFilters())
	require.Equal(t, 1, updater.calls)
	require.Zero(t, restart.calls)
}

type observingRestarter struct {
	recordingRestarter
	observe func()
	failure error
}

func (r *observingRestarter) Restart(filters []*management.Filter) error {
	if r.observe != nil {
		r.observe()
	}
	if r.failure != nil {
		return r.failure
	}
	return r.recordingRestarter.Restart(filters)
}

func TestManagerRetainsPublishedPolicyWhenLegacyCaptureInstallationFails(t *testing.T) {
	restart := &observingRestarter{}
	updater := &recordingApplicationUpdater{}
	m := New("hunter", restart, noopDisconnectMarker{})
	m.SetApplicationFilterUpdater(updater)
	m.SetPolicyChangeCoordinator(&recordingPolicyCoordinator{})
	old := effectiveRule("old")
	require.NoError(t, m.SetInitialFilters([]*management.Filter{old}))
	next := effectiveRule("next")
	require.NoError(t, m.SetInitialFilters([]*management.Filter{next}))
	restart.observe = func() {
		require.Equal(t, []*management.Filter{next}, m.GetFilters(), "legacy restart follows application publication")
		require.Equal(t, 1, m.GetFilterCount())
	}
	restart.failure = errors.New("capture failed")
	err := m.ApplyPendingInitialE()
	require.Error(t, err)
	require.True(t, sharedfilter.IsPolicyPublished(err))
	require.Equal(t, []*management.Filter{next}, m.GetFilters())
	require.False(t, m.hasPendingInitial)
	require.True(t, m.publicationPending.Load())
	require.Equal(t, []*management.Filter{next}, updater.filters[len(updater.filters)-1])
	restart.failure = nil
	require.NoError(t, m.ApplyPendingInitialE())
	require.False(t, m.hasPendingInitial)
	require.Equal(t, []*management.Filter{next}, m.GetFilters())
}

func TestManagerIntersectsAdvertisedAndInstalledCapabilities(t *testing.T) {
	updater := &checkedApplicationUpdater{}
	m := New("hunter", &recordingRestarter{}, noopDisconnectMarker{})
	m.SetApplicationFilterUpdater(updater)
	require.NoError(t, m.SetSupportedFilterTypes([]string{"sip_user", "ip_address"}))
	bpf := effectiveRule("bpf")
	bpf.Type = management.FilterType_FILTER_BPF
	bpf.Pattern = "udp"
	require.ErrorIs(t, m.SetInitialFilters([]*management.Filter{bpf}), sharedfilter.ErrEffectivePolicy)
	ip := effectiveRule("ip")
	ip.Type = management.FilterType_FILTER_IP_ADDRESS
	ip.Pattern = "192.0.2.1"
	require.ErrorIs(t, m.SetInitialFilters([]*management.Filter{ip}), sharedfilter.ErrEffectivePolicy)
	require.NoError(t, m.SetInitialFilters([]*management.Filter{effectiveRule("supported")}))
}

func TestSharedProjectionCountsAndLeaseIDsExcludeInactiveRules(t *testing.T) {
	m := New("hunter", &recordingRestarter{}, noopDisconnectMarker{})
	m.sharedPolicy = &sharedPolicyConsumer{supported: map[string]bool{"sip_user": true}}
	active := effectiveRule("active")
	disabled := effectiveRule("disabled")
	disabled.Enabled = false
	disabled.Type = management.FilterType(999)
	other := effectiveRule("other")
	other.TargetHunters = []string{"hunter2"}
	snapshot := &management.PolicySnapshot{Filters: []*management.Filter{active, disabled, other}}
	got, err := m.sharedFilters(snapshot)
	require.NoError(t, err)
	require.Equal(t, []*management.Filter{active}, got)
	require.Equal(t, map[string]struct{}{"active": {}}, m.captureSelectionIndex(snapshot))
	disabled.Enabled = true
	require.Error(t, func() error { _, err := m.sharedFilters(snapshot); return err }())
}

func TestLatestUnchangedRegistrationCancelsOlderPendingCandidate(t *testing.T) {
	restart := &recordingRestarter{}
	m := New("hunter", restart, noopDisconnectMarker{})
	m.SetApplicationFilterUpdater(&recordingApplicationUpdater{})
	m.SetPolicyChangeCoordinator(&recordingPolicyCoordinator{})
	old := effectiveRule("old")
	next := effectiveRule("next")
	require.NoError(t, m.SetInitialFilters([]*management.Filter{old}))
	require.NoError(t, m.SetInitialFilters([]*management.Filter{next}))
	require.True(t, m.hasPendingInitial)
	require.NoError(t, m.SetInitialFilters([]*management.Filter{old}))
	require.False(t, m.hasPendingInitial)
	require.NoError(t, m.ApplyPendingInitialE())
	require.Zero(t, restart.calls)
	require.Equal(t, []*management.Filter{old}, m.GetFilters())
}

func TestCapabilityRefinementRejectsInstalledOrPendingPolicyBeforeChangingCatalog(t *testing.T) {
	m := New("hunter", &recordingRestarter{}, noopDisconnectMarker{})
	oldCatalog := []string{"bpf", "sip_user", "ip_address"}
	require.NoError(t, m.SetSupportedFilterTypes(oldCatalog))
	m.SetApplicationFilterUpdater(&recordingApplicationUpdater{})
	old := effectiveRule("installed")
	require.NoError(t, m.SetInitialFilters([]*management.Filter{old}))
	m.sharedPolicy = &sharedPolicyConsumer{supported: map[string]bool{"bpf": true, "sip_user": true, "ip_address": true}}
	require.Error(t, m.SetSupportedFilterTypes([]string{"bpf"}))
	require.True(t, m.supportedTypes["sip_user"])
	require.True(t, m.sharedPolicy.supported["sip_user"])
	require.Equal(t, []*management.Filter{old}, m.GetFilters())
	require.NoError(t, m.SetSupportedFilterTypes(oldCatalog))
	require.Equal(t, m.supportedTypes, m.sharedPolicy.supported)
	m.sharedPolicy = nil
	m.SetPolicyChangeCoordinator(&recordingPolicyCoordinator{})
	next := effectiveRule("pending")
	next.Type = management.FilterType_FILTER_IP_ADDRESS
	next.Pattern = "192.0.2.1"
	require.NoError(t, m.SetInitialFilters([]*management.Filter{next}))
	require.True(t, m.hasPendingInitial)
	require.Error(t, m.SetSupportedFilterTypes([]string{"bpf", "sip_user"}))
	require.True(t, m.supportedTypes["ip_address"])
	require.True(t, m.hasPendingInitial)
}

func TestExplicitEmptyCatalogCannotBecomeUnrestricted(t *testing.T) {
	m := New("hunter", &recordingRestarter{}, noopDisconnectMarker{})
	require.NoError(t, m.SetSupportedFilterTypes([]string{}))
	require.NotNil(t, m.supportedTypes)
	require.Error(t, m.SetInitialFilters([]*management.Filter{effectiveRule("active")}))
	require.Zero(t, m.GetFilterCount())
}
