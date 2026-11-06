package filtering

import (
	"errors"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type checkedLocalApp struct {
	mockAppFilterUpdater
	err error
}

func (a *checkedLocalApp) UpdateFiltersChecked(filters []*management.Filter) error {
	if a.err != nil {
		return a.err
	}
	a.UpdateFilters(filters)
	return nil
}
func TestLocalCompleteEmptyInitialPublication(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(map[bool]string{false: "local", true: "shared"}[shared], func(t *testing.T) {
			target := NewLocalTarget(LocalTargetConfig{})
			app := &checkedLocalApp{err: errors.New("publication failed")}
			target.SetApplicationFilter(app)
			apply := func() error {
				if shared {
					return target.ReplaceSharedSnapshot("shared/capture/", nil)
				}
				_, err := target.ApplyFilterBatch(nil)
				return err
			}
			require.Error(t, apply())
			require.False(t, target.policyInitialized)
			require.Zero(t, app.CallCount())
			app.err = nil
			require.NoError(t, apply())
			require.True(t, target.policyInitialized)
			require.Equal(t, 1, app.CallCount())
			require.Empty(t, app.GetFilters())
			require.NoError(t, apply())
			require.Equal(t, 1, app.CallCount(), "identical complete state is already published")
		})
	}
}

func TestLocalMetadataPublicationFailureRetainsPreviousCandidate(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{})
	target.SetApplicationFilter(&mockAppFilterUpdater{})
	coordinator := &recordingLocalFilterCoordinator{}
	target.SetCoordinator(coordinator)
	filter := &management.Filter{Id: "sip", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true, Revision: 1}
	_, err := target.ApplyFilter(filter)
	require.NoError(t, err)
	next := proto.Clone(filter).(*management.Filter)
	next.Description = "renewed"
	next.Revision = 2
	coordinator.err = errors.New("checked publication failed")
	_, err = target.ApplyFilter(next)
	require.Error(t, err)
	require.True(t, proto.Equal(filter, target.GetActiveFilters()[0]))
	require.Len(t, coordinator.Changes(), 1)
	coordinator.err = nil
	_, err = target.ApplyFilter(next)
	require.NoError(t, err)
	require.True(t, proto.Equal(next, target.GetActiveFilters()[0]))
	require.Len(t, coordinator.Changes(), 1)
	require.Len(t, coordinator.metadata, 2)
	require.Equal(t, uint64(2), coordinator.metadata[1].ApplicationFilters[0].Revision)
}

func TestLocalSemanticComparisonPreservesAuthorityChanges(t *testing.T) {
	base := &management.Filter{Id: "radius", Type: management.FilterType_FILTER_RADIUS_COMPOUND, Enabled: true, Revision: 1,
		Radius: &management.RadiusFilterCriteria{GroupId: "group", TaskId: "task", TaskGeneration: 1, Scope: &management.RadiusScopeBinding{OperatorScope: "scope"}, Criteria: []*management.RadiusCriterion{{FilterId: "criterion", FilterRevision: 1, Kind: "username", Value: "alice"}}}}
	policy := func(f *management.Filter) LocalFilterPolicy {
		return LocalFilterPolicy{Filters: []*management.Filter{f}, ApplicationFilters: []*management.Filter{f}}
	}
	renewed := proto.Clone(base).(*management.Filter)
	renewed.Revision = 2
	renewed.Description = "renewal"
	renewed.TargetHunters = []string{"local", "other"}
	renewed.Radius.Criteria[0].FilterRevision = 2
	require.True(t, effectivePoliciesEqual(policy(base), policy(renewed)))
	for _, change := range []func(*management.Filter){
		func(f *management.Filter) { f.Radius.Criteria[0].Value = "bob" },
		func(f *management.Filter) { f.Radius.GroupId = "other" },
		func(f *management.Filter) { f.Radius.TaskGeneration++ },
		func(f *management.Filter) { f.Radius.Scope.OperatorScope = "other" },
		func(f *management.Filter) {
			f.DistributionScope = management.FilterDistributionScope_FILTER_DISTRIBUTION_SCOPE_LOCAL_ONLY
		},
	} {
		changed := proto.Clone(renewed).(*management.Filter)
		change(changed)
		require.False(t, effectivePoliciesEqual(policy(base), policy(changed)))
	}
	require.False(t, effectivePoliciesEqual(policy(base), LocalFilterPolicy{}), "retargeting away/removal changes effective authority")
}

type ownedMetadataCoordinator struct {
	target    *LocalTarget
	attempted func(LocalFilterPolicy)
}

func (c *ownedMetadataCoordinator) ReconcileLocalFilterChange(change LocalFilterChange) error {
	return c.target.ApplyApplicationPolicy(change.Next)
}
func (c *ownedMetadataCoordinator) PublishLocalFilterMetadata(policy LocalFilterPolicy) error {
	if c.attempted != nil {
		c.attempted(policy)
	}
	return c.target.ApplyEquivalentApplicationPolicy(policy)
}
func TestMetadataReceiverRequiresExactTargetOwnedProposal(t *testing.T) {
	target := NewLocalTarget(LocalTargetConfig{SourceID: "local"})
	app := &checkedLocalApp{}
	target.SetApplicationFilter(app)
	coordinator := &ownedMetadataCoordinator{target: target}
	target.SetCoordinator(coordinator)
	filter := &management.Filter{Id: "sip", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true, Revision: 1}
	_, err := target.ApplyFilter(filter)
	require.NoError(t, err)
	previous := LocalFilterPolicy{Filters: []*management.Filter{filter}, ApplicationFilters: []*management.Filter{filter}}
	require.Error(t, target.ApplyEquivalentApplicationPolicy(previous), "no second mutation path outside target ownership")
	renewed := proto.Clone(filter).(*management.Filter)
	renewed.Revision = 2
	coordinator.attempted = func(proposed LocalFilterPolicy) {
		require.Error(t, target.ApplyEquivalentApplicationPolicy(previous), "previous committed metadata cannot overwrite the pending revision")
		forged := clonePolicy(proposed)
		forged.ApplicationFilters[0].TargetHunters = []string{"elsewhere"}
		require.Error(t, target.ApplyEquivalentApplicationPolicy(forged), "declared effective filters cannot disguise retargeted matchers")
	}
	_, err = target.ApplyFilter(renewed)
	require.NoError(t, err)
	require.Equal(t, uint64(2), app.GetFilters()[0].Revision)
	require.Nil(t, target.pendingMetadata)
	require.Error(t, target.ApplyEquivalentApplicationPolicy(previous))
	require.Equal(t, uint64(2), app.GetFilters()[0].Revision)
}

func TestStagedLocalDesiredPolicyMergesWithFirstSharedSnapshot(t *testing.T) {
	for _, remove := range []bool{false, true} {
		t.Run(map[bool]string{false: "edit", true: "remove"}[remove], func(t *testing.T) {
			target := NewLocalTarget(LocalTargetConfig{})
			app := &checkedLocalApp{}
			target.SetApplicationFilter(app)
			local := &management.Filter{Id: "operator-local", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}
			require.NoError(t, target.StageInitialFilters([]*management.Filter{local}))
			require.False(t, target.IsPolicyInitialized())
			require.Zero(t, app.CallCount())
			require.Empty(t, target.GetActiveFilters(), "staging does not install provisional capture authority")
			start := make(chan struct{})
			results := make(chan error, 2)
			go func() {
				<-start
				if remove {
					_, err := target.RemoveFilter(local.Id)
					results <- err
					return
				}
				update := proto.Clone(local).(*management.Filter)
				update.Pattern = "bob"
				_, err := target.ApplyFilter(update)
				results <- err
			}()
			go func() { <-start; results <- target.ReplaceSharedSnapshot("shared/capture/", nil) }()
			close(start)
			require.NoError(t, <-results)
			require.NoError(t, <-results)
			require.True(t, target.IsPolicyInitialized())
			if remove {
				require.Empty(t, target.GetActiveFilters())
				require.Empty(t, app.GetFilters())
			} else {
				require.Len(t, target.GetActiveFilters(), 1)
				require.Equal(t, "bob", target.GetActiveFilters()[0].Pattern)
				require.Len(t, app.GetFilters(), 1)
				require.Equal(t, "bob", app.GetFilters()[0].Pattern)
			}
			require.Error(t, target.StageInitialFilters([]*management.Filter{local}), "late store staging cannot overwrite a concurrent operator edit")
		})
	}
}
