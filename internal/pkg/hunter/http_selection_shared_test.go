//go:build hunter || tap || all

package hunter

import (
	"errors"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func sharedHTTPFilter(t *testing.T, filters ...*management.Filter) *ApplicationFilter {
	t.Helper()
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	require.NoError(t, af.SetHTTPSelectionEnabled(true))
	require.NoError(t, af.UpdateFiltersChecked(filters))
	return af
}

func TestSharedHTTPGroupedOwnerProofSurvivesUntilFinalGuard(t *testing.T) {
	a := &management.Filter{Id: "a", Type: management.FilterType_FILTER_HTTP_URL, Pattern: "/a*", Enabled: true}
	b := &management.Filter{Id: "b", Type: management.FilterType_FILTER_HTTP_URL, Pattern: "/b*", Enabled: true}
	commonRule := &management.Filter{Id: "common", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "example.test", Enabled: true}
	af := sharedHTTPFilter(t, a, b, commonRule)
	var admitted *pipeline.PacketEnvelope
	var projected *data.PacketMetadata
	var seal func() bool
	provider := NewHTTPPacketSelectionProvider(af, func(_ capture.PacketInfo, metadata *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
		env := &pipeline.PacketEnvelope{}
		if !guard(env) {
			if release != nil {
				release()
			}
			return httpcapture.ErrHTTPSelectionRejected
		}
		admitted, projected = env, metadata
		seal = func() bool { defer release(); return guard(env) }
		return nil
	}, nil)
	info := sharedTLSSelectionPacket(t)
	snapshot, err := provider.SnapshotHTTPSelection(info, 1<<20)
	require.NoError(t, err)
	common, err := snapshot.Intersect(snapshot, snapshot.Bytes())
	require.NoError(t, err)
	owners := []httpcapture.HTTPOwnerSelection{{Common: common, Metadata: &types.HTTPMetadata{Host: "example.test", Path: "/a"}}, {Common: common, Metadata: &types.HTTPMetadata{Host: "example.test", Path: "/b"}}}
	budget, err := provider.HTTPOriginalOwnersBudget(snapshot, len(owners))
	require.NoError(t, err)
	selected, err := provider.SelectHTTPOriginalOwners(snapshot, owners, budget)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	require.LessOrEqual(t, selected.Bytes, budget)
	_, err = provider.SelectHTTPOriginalOwners(snapshot, owners, selected.Bytes-1)
	require.ErrorIs(t, err, errHTTPSelectionLimit)
	original := &data.PacketMetadata{Http: &data.HTTPMetadata{Host: "private.test"}}
	released := 0
	require.NoError(t, selected.ForwardRetained(info, original, nil, func() { released++ }))
	require.Equal(t, []string{"common"}, admitted.InheritedMatchedFilterIDs)
	require.Len(t, admitted.LocalSelection.Owners, 2)
	require.Nil(t, projected.Http, "a multi-owner original cannot claim one typed transaction")
	require.Equal(t, "HTTP", projected.Protocol)
	require.Equal(t, "10.0.0.1", projected.SrcIp)
	require.Equal(t, "private.test", original.Http.Host, "metadata projection is detached")
	require.True(t, seal())
	require.Equal(t, 1, released)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b}))
	selected, err = provider.SelectHTTPOriginalOwners(snapshot, owners, budget)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	require.NoError(t, selected.ForwardRetained(info, nil, nil, func() { released++ }))
	require.Empty(t, admitted.MatchedFilterIDs, "disjoint owner alternatives select an original without a common flat authority ID")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{b}))
	require.False(t, seal())
	require.Equal(t, 2, released)
	require.ErrorIs(t, selected.ForwardRetained(info, nil, nil, func() { released++ }), httpcapture.ErrHTTPSelectionRejected)
	require.Equal(t, 3, released)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b, commonRule}))
	selected, err = provider.SelectHTTPOriginalOwners(snapshot, owners, budget)
	require.NoError(t, err)
	require.Nil(t, selected.ForwardRetained, "re-adding a rule cannot revive captured predicates")
}

func TestSharedHTTPPureSizingForeignScopeAndIndependentAdmission(t *testing.T) {
	ip := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true}
	af := sharedHTTPFilter(t, ip)
	publish := func(_ capture.PacketInfo, _ *data.PacketMetadata, _ func(*pipeline.PacketEnvelope) bool, _ func()) error {
		return nil
	}
	provider := NewHTTPPacketSelectionProvider(af, publish, nil)
	other := NewHTTPPacketSelectionProvider(sharedHTTPFilter(t, ip), publish, nil)
	info := sharedTLSSelectionPacket(t)
	budget, err := provider.HTTPSnapshotSelectionBudget(info, 1<<20)
	require.NoError(t, err)
	snapshot, err := provider.SnapshotHTTPSelection(info, budget)
	require.NoError(t, err)
	require.Equal(t, budget, snapshot.Bytes())
	_, err = provider.SnapshotHTTPSelection(info, budget-1)
	require.ErrorIs(t, err, errHTTPSelectionLimit)
	foreign, err := other.SnapshotHTTPSelection(info, 1<<20)
	require.NoError(t, err)
	_, err = snapshot.Intersect(foreign, 1<<20)
	require.ErrorIs(t, err, errHTTPSelectionScope)
	_, err = provider.HTTPOriginalOwnersBudget(foreign, 0)
	require.ErrorIs(t, err, errHTTPSelectionScope)
	_, err = provider.SelectHTTPOriginalOwners(snapshot, []httpcapture.HTTPOwnerSelection{{Common: foreign, Metadata: &types.HTTPMetadata{}}}, 1<<20)
	require.ErrorIs(t, err, errHTTPSelectionScope)
	_, err = provider.HTTPOriginalOwnersBudget(snapshot, int(^uint(0)>>1))
	require.ErrorIs(t, err, errHTTPSelectionLimit)
	independent := snapshot.(httpcapture.HTTPIndependentSnapshot)
	copy, err := independent.IndependentSnapshot(independent.IndependentSnapshotSize())
	require.NoError(t, err)
	selected, err := provider.SelectHTTPOriginal(copy)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	common, err := snapshot.Intersect(snapshot, snapshot.Bytes())
	require.NoError(t, err)
	require.Empty(t, common.(*httpSelectionSnapshot).direct, "packet-local IP evidence cannot move to contributors")
	require.Zero(t, testing.AllocsPerRun(10, func() {
		_, a := provider.HTTPSnapshotSelectionBudget(info, 1<<20)
		_, b := provider.HTTPOriginalOwnersBudget(snapshot, 2)
		if a != nil || b != nil {
			panic("unexpected budget refusal")
		}
	}), "native sizing must allocate no auxiliary state")
}

func TestSharedHTTPUnfilteredBudgetPublisherErrorAndLocalGuard(t *testing.T) {
	af := sharedHTTPFilter(t)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	require.NoError(t, af.UpdateFiltersChecked(nil))
	failure := errors.New("publisher failed")
	incidents, originals := 0, uint64(0)
	provider := NewHTTPPacketSelectionProvider(af, func(_ capture.PacketInfo, _ *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
		defer release()
		if !guard(&pipeline.PacketEnvelope{}) {
			return httpcapture.ErrHTTPSelectionRejected
		}
		return failure
	}, func(_ string, n uint64) { incidents++; originals += n })
	info := sharedTLSSelectionPacket(t)
	snapshot, err := provider.SnapshotHTTPSelection(info, 1<<20)
	require.NoError(t, err)
	budget, err := provider.HTTPOriginalOwnersBudget(snapshot, 0)
	require.NoError(t, err)
	base, err := httpGroupedBaseBudget(0, int(^uint(0)>>1))
	require.NoError(t, err)
	require.Equal(t, base+httpProofEntryBytes+len(unfilteredSelection), budget, "independent no-filter proof needs a retained direct entry")
	selected, err := provider.SelectHTTPOriginalOwners(snapshot, nil, budget)
	require.NoError(t, err)
	require.Equal(t, budget, selected.Bytes)
	released := 0
	require.ErrorIs(t, selected.ForwardRetained(info, nil, nil, func() { released++ }), failure)
	require.ErrorIs(t, selected.ForwardRetained(info, nil, func() bool { return false }, func() { released++ }), httpcapture.ErrHTTPSelectionRejected)
	require.Equal(t, 2, released)
	provider.RecordHTTPLoss("analysis-only", 0)
	provider.RecordHTTPLoss("unpublished", 2)
	require.Equal(t, 2, incidents)
	require.EqualValues(t, 2, originals)
}
