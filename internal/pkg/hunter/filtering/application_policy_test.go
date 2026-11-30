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

type applicationBoundaryCoordinator struct {
	application, strict, historical int
	useRestart                      bool
	before, after                   error
}

func (c *applicationBoundaryCoordinator) ApplyPolicyChange(apply func() error) error {
	c.strict++
	return apply()
}
func (c *applicationBoundaryCoordinator) ApplyPolicyChangeWithHistoricalReplay(apply, replay func() error) error {
	c.historical++
	if err := apply(); err != nil {
		return err
	}
	return replay()
}
func (c *applicationBoundaryCoordinator) ApplyApplicationPolicyChange(hotReload, restartCapture, startReplay func() error) error {
	c.application++
	if c.before != nil {
		return c.before
	}
	install := hotReload
	if c.useRestart {
		install = restartCapture
	}
	if err := install(); err != nil {
		return err
	}
	if c.after != nil {
		return c.after
	}
	if startReplay != nil {
		return startReplay()
	}
	return nil
}
func applicationRule(id, pattern string) *management.Filter {
	return &management.Filter{Id: id, Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: pattern, Enabled: true}
}
func applicationBPF(id, pattern string) *management.Filter {
	return &management.Filter{Id: id, Type: management.FilterType_FILTER_BPF, Pattern: pattern, Enabled: true}
}
func applicationRADIUS(id string) *management.Filter {
	return &management.Filter{Id: id, Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice", Enabled: true, Revision: 1}
}
func publishApplicationPolicy(t *testing.T, m *Manager, next []*management.Filter, replay func() error) error {
	t.Helper()
	require.NoError(t, m.SetInitialFilters(next))
	return m.ApplyPendingInitialWithHistoricalReplay(replay)
}

func TestRegistrationAndSubscriptionReorderedApplicationSnapshot(t *testing.T) {
	restarter := &recordingRestarter{}
	updater := &recordingApplicationUpdater{}
	coordinator := &applicationBoundaryCoordinator{}
	m := New("edge", restarter, noopDisconnectMarker{})
	m.SetApplicationFilterUpdater(updater)
	m.SetPolicyChangeCoordinator(coordinator)
	a, b := applicationRule("a", "*complete"), applicationRule("b", "forged")
	require.NoError(t, m.SetInitialFilters([]*management.Filter{a, b}))
	initialCalls := updater.calls

	// Older processors can enumerate the same map in a different order for
	// registration, the initial subscription snapshot, and a later reconnect.
	echo := []*management.Filter{b, a}
	m.handleUpdate(&management.FilterUpdate{Snapshot: true, Filters: echo})
	require.Zero(t, coordinator.application)
	require.NoError(t, m.SetInitialFilters(echo))
	require.False(t, m.hasPendingInitial)
	require.Equal(t, initialCalls, updater.calls)
	require.Zero(t, restarter.calls)

	// A change under an existing ID must still cross the policy boundary.
	m.handleUpdate(&management.FilterUpdate{Snapshot: true, Filters: []*management.Filter{b, applicationRule("a", "changed")}})
	require.Equal(t, 1, coordinator.application)
	require.Equal(t, initialCalls+1, updater.calls)
}

func TestApplicationPolicyMatcherOnlyPublicationAndKernelChanges(t *testing.T) {
	for _, tc := range []struct {
		name      string
		old, next []*management.Filter
		hot       bool
	}{
		{"application only", []*management.Filter{applicationRule("mail", "old")}, []*management.Filter{applicationRule("mail", "new")}, true},
		{"add BPF", []*management.Filter{applicationRule("mail", "old")}, []*management.Filter{applicationBPF("bpf", "tcp"), applicationRule("mail", "new")}, false},
		{"remove BPF", []*management.Filter{applicationBPF("bpf", "tcp")}, []*management.Filter{applicationRule("mail", "new")}, false},
		{"change BPF", []*management.Filter{applicationBPF("bpf", "tcp")}, []*management.Filter{applicationBPF("bpf", "udp")}, false},
		{"same BPF changed metadata", []*management.Filter{applicationBPF("old-id", "tcp")}, []*management.Filter{{Id: "new-id", Type: management.FilterType_FILTER_BPF, Pattern: "tcp", Enabled: true, Description: "presentation", Revision: 9}}, true},
		{"reordered and duplicated BPF terms", []*management.Filter{applicationBPF("a", "tcp"), applicationBPF("b", "udp")}, []*management.Filter{applicationBPF("c", "udp"), applicationBPF("d", "tcp"), applicationBPF("e", "tcp")}, false},
		{"same ordered BPF patterns with new identities", []*management.Filter{applicationBPF("a", "vlan"), applicationBPF("b", "ip")}, []*management.Filter{applicationBPF("c", "vlan"), applicationBPF("d", "ip")}, true},
		{"VLAN branch reorder", []*management.Filter{applicationBPF("a", "vlan"), applicationBPF("b", "ip")}, []*management.Filter{applicationBPF("c", "ip"), applicationBPF("d", "vlan")}, false},
		{"same identities with reversed VLAN branches", []*management.Filter{applicationBPF("a", "vlan"), applicationBPF("b", "ip")}, []*management.Filter{applicationBPF("b", "ip"), applicationBPF("a", "vlan")}, false},
		{"VLAN duplicate changes decoder offsets", []*management.Filter{applicationBPF("a", "vlan"), applicationBPF("b", "ip")}, []*management.Filter{applicationBPF("c", "vlan"), applicationBPF("d", "vlan"), applicationBPF("e", "ip")}, false},
		{"MPLS duplicate changes decoder offsets", []*management.Filter{applicationBPF("a", "mpls"), applicationBPF("b", "ip")}, []*management.Filter{applicationBPF("c", "mpls"), applicationBPF("d", "mpls"), applicationBPF("e", "ip")}, false},
		{"RADIUS widening", []*management.Filter{applicationRule("mail", "old")}, []*management.Filter{applicationRule("mail", "new"), applicationRADIUS("radius")}, false},
		{"RADIUS narrowing", []*management.Filter{applicationRADIUS("radius")}, []*management.Filter{applicationRule("mail", "new")}, false},
		{"same RADIUS presence", []*management.Filter{applicationRADIUS("old")}, []*management.Filter{applicationRADIUS("new")}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restarter := &recordingRestarter{}
			updater := &recordingApplicationUpdater{}
			coordinator := &applicationBoundaryCoordinator{}
			m := New("edge", restarter, noopDisconnectMarker{})
			m.SetApplicationFilterUpdater(updater)
			m.SetPolicyChangeCoordinator(coordinator)
			require.NoError(t, m.SetInitialFilters(tc.old))
			priorRestarts := restarter.calls
			require.NoError(t, publishApplicationPolicy(t, m, tc.next, nil))
			if tc.hot {
				require.Equal(t, 1, coordinator.application)
				require.Zero(t, coordinator.strict)
				require.Equal(t, priorRestarts, restarter.calls)
			} else {
				require.Zero(t, coordinator.application)
				require.Equal(t, 1, coordinator.strict)
				require.Equal(t, priorRestarts+1, restarter.calls)
			}
			require.Equal(t, m.GetFilters(), updater.filters[len(updater.filters)-1])
			require.False(t, m.hasPendingInitial)
		})
	}
}

type equivalentApplicationRestarter struct {
	recordingRestarter
	equivalent bool
	checks     int
}

func (r *equivalentApplicationRestarter) CapturePolicyEquivalent([]*management.Filter, []*management.Filter) bool {
	r.checks++
	return r.equivalent
}
func TestApplicationPolicyUsesActualCaptureEquivalence(t *testing.T) {
	for _, equivalent := range []bool{false, true} {
		t.Run(map[bool]string{true: "equivalent", false: "different"}[equivalent], func(t *testing.T) {
			r := &equivalentApplicationRestarter{equivalent: equivalent}
			c := &applicationBoundaryCoordinator{}
			m := New("edge", r, noopDisconnectMarker{})
			m.SetApplicationFilterUpdater(&recordingApplicationUpdater{})
			m.SetPolicyChangeCoordinator(c)
			require.NoError(t, m.SetInitialFilters([]*management.Filter{applicationRule("mail", "old")}))
			require.NoError(t, publishApplicationPolicy(t, m, []*management.Filter{applicationRule("mail", "new"), applicationRADIUS("radius")}, nil))
			require.Equal(t, 1, r.checks)
			if equivalent {
				require.Equal(t, 1, c.application)
				require.Zero(t, r.calls)
			} else {
				require.Equal(t, 1, c.strict)
				require.Equal(t, 1, r.calls)
			}
		})
	}
}

func TestApplicationPolicyCoordinatorChoosesRestartAndReceivesReplay(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{true: "event fallback", false: "packet hotreload"}[restart], func(t *testing.T) {
			r := &recordingRestarter{}
			u := &recordingApplicationUpdater{}
			c := &applicationBoundaryCoordinator{useRestart: restart}
			m := New("edge", r, noopDisconnectMarker{})
			m.SetApplicationFilterUpdater(u)
			m.SetPolicyChangeCoordinator(c)
			require.NoError(t, m.SetInitialFilters([]*management.Filter{applicationRule("mail", "old")}))
			replays := 0
			require.NoError(t, publishApplicationPolicy(t, m, []*management.Filter{applicationRule("mail", "new")}, func() error { replays++; return nil }))
			require.Equal(t, 1, replays)
			require.Equal(t, 1, c.application)
			require.Equal(t, 2, u.calls)
			if restart {
				require.Equal(t, 1, r.calls)
			} else {
				require.Zero(t, r.calls)
			}
		})
	}
}

func TestApplicationPolicyLegacyCoordinatorAndMissingUpdaterRemainStrict(t *testing.T) {
	for _, withUpdater := range []bool{false, true} {
		t.Run(map[bool]string{true: "legacy coordinator", false: "missing updater"}[withUpdater], func(t *testing.T) {
			r := &recordingRestarter{}
			m := New("edge", r, noopDisconnectMarker{})
			legacy := &recordingPolicyCoordinator{}
			c := &applicationBoundaryCoordinator{}
			if withUpdater {
				m.SetApplicationFilterUpdater(&recordingApplicationUpdater{})
				m.SetPolicyChangeCoordinator(legacy)
			} else {
				m.SetPolicyChangeCoordinator(c)
			}
			require.NoError(t, m.SetInitialFilters([]*management.Filter{applicationRule("mail", "old")}))
			require.NoError(t, publishApplicationPolicy(t, m, []*management.Filter{applicationRule("mail", "new")}, nil))
			require.Equal(t, 1, r.calls)
			if withUpdater {
				require.Equal(t, 1, legacy.calls)
			} else {
				require.Zero(t, c.application)
				require.Equal(t, 1, c.strict)
			}
		})
	}
}

type applicationCheckedUpdater struct {
	recordingApplicationUpdater
	failure error
}

func (u *applicationCheckedUpdater) UpdateFiltersChecked(filters []*management.Filter) error {
	if u.failure != nil {
		return u.failure
	}
	u.UpdateFilters(filters)
	return nil
}
func TestApplicationPolicyFailureKeepsPublishedAuthorityDistinctFromRejection(t *testing.T) {
	for _, mode := range []string{"before publication", "updater failure", "after publication"} {
		t.Run(mode, func(t *testing.T) {
			r := &recordingRestarter{}
			u := &applicationCheckedUpdater{}
			c := &applicationBoundaryCoordinator{}
			m := New("edge", r, noopDisconnectMarker{})
			m.SetApplicationFilterUpdater(u)
			m.SetPolicyChangeCoordinator(c)
			old := applicationRule("mail", "old")
			next := applicationRule("mail", "new")
			require.NoError(t, m.SetInitialFilters([]*management.Filter{old}))
			previous := m.GetFilters()
			failure := errors.New("injected publication failure")
			switch mode {
			case "before publication":
				c.before = failure
			case "updater failure":
				u.failure = failure
			case "after publication":
				c.after = failure
			}
			err := publishApplicationPolicy(t, m, []*management.Filter{next}, nil)
			require.ErrorIs(t, err, failure)
			require.Zero(t, r.calls)
			if mode == "after publication" {
				require.True(t, sharedfilter.IsPolicyPublished(err))
				require.Equal(t, []*management.Filter{next}, m.GetFilters())
				require.False(t, m.hasPendingInitial)
				require.True(t, m.publicationPending.Load())
				require.True(t, proto.Equal(next, u.filters[len(u.filters)-1][0]))
				require.Equal(t, 2, u.calls, "postpublication failure must not install old definitions again")
			} else {
				require.False(t, sharedfilter.IsPolicyPublished(err))
				require.Equal(t, previous, m.GetFilters())
				require.True(t, m.hasPendingInitial)
				require.True(t, proto.Equal(old, u.filters[len(u.filters)-1][0]))
				require.Equal(t, 1, u.calls)
			}
			c.before = nil
			c.after = nil
			u.failure = nil
			require.NoError(t, m.ApplyPendingInitialE())
			require.False(t, m.hasPendingInitial)
			require.Equal(t, []*management.Filter{next}, m.GetFilters())
		})
	}
}

type legacyApplicationReplayCoordinator struct{ calls int }

func (c *legacyApplicationReplayCoordinator) ApplyPolicyChange(apply func() error) error {
	return apply()
}
func (c *legacyApplicationReplayCoordinator) ApplyPolicyChangeWithHistoricalReplay(apply, replay func() error) error {
	c.calls++
	if err := apply(); err != nil {
		return err
	}
	return replay()
}
func TestApplicationPolicyStrictFallbackPreservesHistoricalReplay(t *testing.T) {
	for _, mode := range []string{"legacy coordinator", "kernel change"} {
		t.Run(mode, func(t *testing.T) {
			r := &recordingRestarter{}
			m := New("edge", r, noopDisconnectMarker{})
			m.SetApplicationFilterUpdater(&recordingApplicationUpdater{})
			legacy := &legacyApplicationReplayCoordinator{}
			current := &applicationBoundaryCoordinator{}
			old, next := applicationRule("mail", "old"), applicationRule("mail", "new")
			if mode == "legacy coordinator" {
				m.SetPolicyChangeCoordinator(legacy)
			} else {
				m.SetPolicyChangeCoordinator(current)
				old = applicationBPF("bpf", "tcp")
				next = applicationBPF("bpf", "udp")
			}
			require.NoError(t, m.SetInitialFilters([]*management.Filter{old}))
			baseline := r.calls
			replayed := 0
			require.NoError(t, publishApplicationPolicy(t, m, []*management.Filter{next}, func() error { replayed++; return nil }))
			require.Equal(t, 1, replayed)
			require.Equal(t, baseline+1, r.calls)
			if mode == "legacy coordinator" {
				require.Equal(t, 1, legacy.calls)
			} else {
				require.Equal(t, 1, current.historical)
				require.Zero(t, current.application)
			}
		})
	}
}

func TestApplicationPolicyBPFSequenceIgnoresOnlyInactiveAndEmptyTerms(t *testing.T) {
	left := []*management.Filter{applicationBPF("a", "vlan"), nil, {Id: "disabled", Enabled: false, Type: management.FilterType_FILTER_BPF, Pattern: "mpls"}, applicationBPF("empty", ""), applicationRule("mail", "subject"), applicationBPF("b", "ip")}
	right := []*management.Filter{applicationBPF("renamed", "vlan"), applicationBPF("renamed-ip", "ip")}
	require.True(t, sameBPFPatterns(left, right))
	require.False(t, sameBPFPatterns(left, []*management.Filter{applicationBPF("ip", "ip"), applicationBPF("vlan", "vlan")}))
	require.False(t, sameBPFPatterns(right, []*management.Filter{applicationBPF("vlan-a", "vlan"), applicationBPF("vlan-b", "vlan"), applicationBPF("ip", "ip")}))
}
