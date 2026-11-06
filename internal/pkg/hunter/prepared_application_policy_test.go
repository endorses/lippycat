//go:build hunter || tap || all

package hunter

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/stretchr/testify/require"
)

type preparedAdmissionTestPolicy struct {
	commit func() error
	close  func() error
}

func (p *preparedAdmissionTestPolicy) Commit() error { return p.commit() }
func (p *preparedAdmissionTestPolicy) Close() error  { return p.close() }

func preparedRule(id, pattern string) *management.Filter {
	return &management.Filter{Id: id, Type: management.FilterType_FILTER_SIP_USER, Pattern: pattern, Enabled: true}
}

func TestPreparedApplicationPolicyAbortAndStaleCommitPreserveLifetime(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	defer af.Close()
	old := preparedRule("old", "alice")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{old}))
	lifetime := af.selectionFingerprints[old.Id]
	candidate, err := af.PrepareFiltersStateChecked([]*management.Filter{preparedRule("new", "bob")}, true)
	require.NoError(t, err)
	require.Equal(t, lifetime, af.selectionFingerprints[old.Id])
	require.NoError(t, candidate.Close())
	require.NoError(t, candidate.Close())
	require.Error(t, candidate.Commit())
	require.Equal(t, lifetime, af.selectionFingerprints[old.Id])

	candidate, err = af.PrepareFiltersStateChecked([]*management.Filter{preparedRule("new", "bob")}, true)
	require.NoError(t, err)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{old}))
	require.Error(t, candidate.Commit(), "intervening publication invalidates baseline")
	require.NoError(t, candidate.Close())
	require.Equal(t, lifetime, af.selectionFingerprints[old.Id])
}

func TestPreparedApplicationPolicyCommitConsumesDetachedSnapshot(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	defer af.Close()
	old := preparedRule("old", "alice")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{old}))
	lifetime := af.selectionFingerprints[old.Id]
	candidate, err := af.PrepareFiltersStateChecked([]*management.Filter{old}, true)
	require.NoError(t, err)
	old.Pattern = "mutated-after-prepare"
	require.NoError(t, candidate.Commit())
	require.Error(t, candidate.Commit())
	require.NoError(t, candidate.Close())
	require.Equal(t, "alice", af.sipUsers[0].pattern)
	require.Equal(t, lifetime, af.selectionFingerprints[old.Id])
}

func TestPreparedApplicationPolicyInvalidLaterRuleDoesNotPublish(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	defer af.Close()
	old := preparedRule("old", "alice")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{old}))
	lifetime := af.selectionFingerprints[old.Id]
	candidate, err := af.PrepareFiltersStateChecked([]*management.Filter{preparedRule("new", "bob"), preparedRule("bad", "a*b")}, true)
	require.Error(t, err)
	require.Nil(t, candidate)
	require.Equal(t, lifetime, af.selectionFingerprints[old.Id])
	require.Equal(t, "alice", af.sipUsers[0].pattern)
}

func TestPreparedApplicationPolicyRefusesLegacyAdmissionObserver(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	defer af.Close()
	calls := 0
	require.NoError(t, af.SetAdmissionObserver(func([]netip.Prefix, bool) error { calls++; return nil }))
	candidate, err := af.PrepareFiltersStateChecked([]*management.Filter{preparedRule("new", "bob")}, true)
	require.ErrorContains(t, err, "transactional")
	require.Nil(t, candidate)
	require.Equal(t, 1, calls)
	require.False(t, af.IsPolicyInitialized())
}

func TestPreparedApplicationPolicyAcceleratorIsIndependentlyOwned(t *testing.T) {
	af, err := NewApplicationFilter(&gpuaccel.GPUConfig{Enabled: true, Backend: "cpu-simd", PatternAlgorithm: gpuaccel.PatternAlgorithmAhoCorasick, MaxBatchSize: 8})
	require.NoError(t, err)
	defer af.Close()
	require.NotNil(t, af.gpuAccel.Backend())
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{preparedRule("old", "alice")}))
	oldBackend := af.gpuAccel.Backend()
	candidate, err := af.PrepareFiltersStateChecked([]*management.Filter{preparedRule("new", "bob")}, true)
	require.NoError(t, err)
	prepared := candidate.(*preparedApplicationPolicy)
	require.NotSame(t, oldBackend, prepared.candidate.gpuAccel.Backend())
	results, err := oldBackend.MatchWithAutomaton("default", [][]byte{[]byte("alice"), []byte("bob")})
	require.NoError(t, err)
	require.Equal(t, [][]int{{0}, nil}, results, "preparation cannot rebuild the active accelerator")
	require.NoError(t, candidate.Close())
	results, err = oldBackend.MatchWithAutomaton("default", [][]byte{[]byte("alice")})
	require.NoError(t, err)
	require.Equal(t, [][]int{{0}}, results, "aborting cannot clean up the active backend")

	candidate, err = af.PrepareFiltersStateChecked([]*management.Filter{preparedRule("new", "bob")}, true)
	require.NoError(t, err)
	require.NoError(t, candidate.Commit())
	require.NoError(t, candidate.Close())
	results, err = af.gpuAccel.Backend().MatchWithAutomaton("default", [][]byte{[]byte("bob")})
	require.NoError(t, err)
	require.Equal(t, [][]int{{0}}, results)
}

func TestPreparedApplicationAdmissionFailureCannotRevokeLiveProof(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	defer af.Close()
	old := preparedRule("old", "alice")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{old}))
	lifetime := af.selectionFingerprints[old.Id]
	fail := false
	commits, closes := 0, 0
	require.NoError(t, af.SetAdmissionPolicyPreparer(func([]netip.Prefix, bool) (filtering.PreparedApplicationPolicy, error) {
		return &preparedAdmissionTestPolicy{
			commit: func() error {
				_ = af.GetNoFilterPolicy() // participant queries do not deadlock
				commits++
				if fail {
					return errors.New("admission installation rejected")
				}
				return nil
			},
			close: func() error { closes++; return nil },
		}, nil
	}))
	require.Equal(t, 1, commits)
	require.Equal(t, 1, closes)
	fail = true
	candidate, err := af.PrepareFiltersStateChecked([]*management.Filter{preparedRule("new", "bob")}, true)
	require.NoError(t, err)
	require.Equal(t, 1, commits, "preparation does not install admission")
	require.ErrorContains(t, candidate.Commit(), "admission installation rejected")
	require.NoError(t, candidate.Close())
	require.Equal(t, lifetime, af.selectionFingerprints[old.Id])
	require.Equal(t, "alice", af.sipUsers[0].pattern)
	require.Equal(t, 2, closes)
	require.Error(t, af.SetAdmissionObserver(func([]netip.Prefix, bool) error { return nil }))
	// Compatibility checked publication participates in the same transaction.
	require.Error(t, af.UpdateFiltersChecked([]*management.Filter{preparedRule("new", "bob")}))
	require.Equal(t, lifetime, af.selectionFingerprints[old.Id])
	fail = false
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{old}))
	require.Equal(t, lifetime, af.selectionFingerprints[old.Id])
}

func TestPreparedApplicationRADIUSRenewalPublishesLatestReferencesAtCommit(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	defer af.Close()
	rule := &management.Filter{Id: "compound", Type: management.FilterType_FILTER_RADIUS_COMPOUND, Enabled: true, Revision: 1,
		Radius: &management.RadiusFilterCriteria{GroupId: "group", TaskId: "task", TaskGeneration: 1,
			Scope:    &management.RadiusScopeBinding{OperatorScope: "operator", ProfileRevision: "v1", OriginNodeId: "hunter", SourceId: "eth0"},
			Criteria: []*management.RadiusCriterion{{FilterId: "username", FilterRevision: 1, Kind: "username", Value: "alice@example.test", TargetKind: "nai"}}}}
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
	lifetime := af.selectionFingerprints[rule.Id]
	oldGroup := af.radiusFilters[0].group
	oldRef := radius.AttributionReference{CriterionGroupID: "group", TaskID: "task", TaskGeneration: 1,
		Scope:    radius.CaptureScope{OperatorScope: "operator", ProfileRevision: "v1", OriginNodeID: "hunter", SourceID: "eth0"},
		Criteria: []radius.CriterionReference{{FilterID: "username", FilterRevision: 1, TargetKind: "nai", AttributeType: 1, Value: []byte("alice@example.test")}}}
	require.True(t, af.RADIUSEvidenceCurrent(oldRef))
	rule.Revision = 2
	rule.Radius.Criteria[0].FilterRevision = 2
	candidate, err := af.PrepareFiltersStateChecked([]*management.Filter{rule}, true)
	require.NoError(t, err)
	require.Same(t, oldGroup, af.radiusFilters[0].group)
	require.True(t, af.RADIUSEvidenceCurrent(oldRef))
	require.NoError(t, candidate.Close())
	require.Same(t, oldGroup, af.radiusFilters[0].group)
	candidate, err = af.PrepareFiltersStateChecked([]*management.Filter{rule}, true)
	require.NoError(t, err)
	require.NoError(t, candidate.Commit())
	require.NoError(t, candidate.Close())
	require.Equal(t, lifetime, af.selectionFingerprints[rule.Id], "metadata renewal preserves selecting lifetime")
	require.False(t, af.RADIUSEvidenceCurrent(oldRef))
	oldRef.Criteria[0].FilterRevision = 2
	require.True(t, af.RADIUSEvidenceCurrent(oldRef), "committed matcher carries latest immutable RADIUS references")
}

func TestAdmissionPreparerInstallationCannotRacePastCheckedPublication(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	defer af.Close()
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	for range 250 {
		require.NoError(t, af.SetAdmissionPolicyPreparer(nil))
		require.NoError(t, af.UpdateFiltersChecked(nil))
		publishedUnfiltered := true
		start := make(chan struct{})
		results := make(chan error, 2)
		go func() {
			<-start
			results <- af.SetAdmissionPolicyPreparer(func(_ []netip.Prefix, noFilters bool) (filtering.PreparedApplicationPolicy, error) {
				return &preparedAdmissionTestPolicy{
					commit: func() error { publishedUnfiltered = noFilters; return nil },
					close:  func() error { return nil },
				}, nil
			})
		}()
		go func() {
			<-start
			results <- af.UpdateFiltersChecked([]*management.Filter{preparedRule("identity", "alice")})
		}()
		close(start)
		require.NoError(t, <-results)
		require.NoError(t, <-results)
		require.False(t, publishedUnfiltered, "either ordering must publish admission for the final authoritative matcher")
	}
}
