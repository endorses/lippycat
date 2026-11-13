//go:build hunter || tap || all

package hunter

import (
	"errors"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

var sharedMailSelectionRejected = errors.New("shared mail selection rejected")

func sharedMailFilter(t *testing.T, filters ...*management.Filter) *ApplicationFilter {
	t.Helper()
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)

	require.NoError(t, af.UpdateFiltersChecked(filters))
	return af
}

func TestSharedMailGroupedOwnerProofSurvivesUntilFinalGuard(t *testing.T) {
	a := &management.Filter{Id: "a", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "a*", Enabled: true}
	b := &management.Filter{Id: "b", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "b*", Enabled: true}
	commonRule := &management.Filter{Id: "common", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "*", Enabled: true}
	af := sharedMailFilter(t, a, b, commonRule)
	var admitted *pipeline.PacketEnvelope
	var projected *data.PacketMetadata
	var seal func() bool
	provider := NewMailPacketSelectionProvider(af, func(_ capture.PacketInfo, metadata *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
		env := &pipeline.PacketEnvelope{}
		if !guard(env) {
			if release != nil {
				release()
			}
			return sharedMailSelectionRejected
		}
		admitted, projected = env, metadata
		seal = func() bool { defer release(); return guard(env) }
		return nil
	}, nil)
	info := sharedTLSSelectionPacket(t)
	snapshot, err := provider.SnapshotMailSelection(info, 1<<20)
	require.NoError(t, err)
	common, err := snapshot.Intersect(snapshot, snapshot.Bytes())
	require.NoError(t, err)
	owners := []email.MailOwnerSelection{{Common: common, Metadata: &types.EmailMetadata{Subject: "a"}}, {Common: common, Metadata: &types.EmailMetadata{Subject: "b"}}}
	budget, err := provider.MailOriginalOwnersBudget(snapshot, len(owners))
	require.NoError(t, err)
	selected, err := provider.SelectMailOriginalOwners(snapshot, owners, budget)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	require.LessOrEqual(t, selected.Bytes, budget)
	_, err = provider.SelectMailOriginalOwners(snapshot, owners, selected.Bytes-1)
	require.ErrorIs(t, err, errMailSelectionLimit)
	original := &data.PacketMetadata{Email: &data.EmailMetadata{Subject: "private.test"}}
	released := 0
	require.NoError(t, selected.ForwardRetained(info, original, nil, func() { released++ }))
	require.Equal(t, []string{"common"}, admitted.InheritedMatchedFilterIDs)
	require.Len(t, admitted.LocalSelection.Owners, 2)
	require.Nil(t, projected.Email, "a multi-owner original cannot claim one typed transaction")
	require.Equal(t, "SMTP", projected.Protocol)
	require.Equal(t, "10.0.0.1", projected.SrcIp)
	require.Equal(t, "private.test", original.Email.Subject, "metadata projection is detached")
	require.True(t, seal())
	require.Equal(t, 1, released)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b}))
	selected, err = provider.SelectMailOriginalOwners(snapshot, owners, budget)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	require.NoError(t, selected.ForwardRetained(info, nil, nil, func() { released++ }))
	require.Empty(t, admitted.MatchedFilterIDs, "disjoint owner alternatives select an original without a common flat authority ID")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{b}))
	require.False(t, seal())
	require.Equal(t, 2, released)
	require.ErrorIs(t, selected.ForwardRetained(info, nil, nil, func() { released++ }), sharedMailSelectionRejected)
	require.Equal(t, 3, released)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{a, b, commonRule}))
	selected, err = provider.SelectMailOriginalOwners(snapshot, owners, budget)
	require.NoError(t, err)
	require.Nil(t, selected.ForwardRetained, "re-adding a rule cannot revive captured predicates")
}

func TestSharedMailPureSizingForeignScopeAndIndependentAdmission(t *testing.T) {
	ip := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true}
	af := sharedMailFilter(t, ip)
	publish := func(_ capture.PacketInfo, _ *data.PacketMetadata, _ func(*pipeline.PacketEnvelope) bool, _ func()) error {
		return nil
	}
	provider := NewMailPacketSelectionProvider(af, publish, nil)
	other := NewMailPacketSelectionProvider(sharedMailFilter(t, ip), publish, nil)
	info := sharedTLSSelectionPacket(t)
	budget, err := provider.MailSnapshotSelectionBudget(info, 1<<20)
	require.NoError(t, err)
	snapshot, err := provider.SnapshotMailSelection(info, budget)
	require.NoError(t, err)
	require.Equal(t, budget, snapshot.Bytes())
	_, err = provider.SnapshotMailSelection(info, budget-1)
	require.ErrorIs(t, err, errMailSelectionLimit)
	foreign, err := other.SnapshotMailSelection(info, 1<<20)
	require.NoError(t, err)
	_, err = snapshot.Intersect(foreign, 1<<20)
	require.ErrorIs(t, err, errMailSelectionScope)
	_, err = provider.MailOriginalOwnersBudget(foreign, 0)
	require.ErrorIs(t, err, errMailSelectionScope)
	_, err = provider.SelectMailOriginalOwners(snapshot, []email.MailOwnerSelection{{Common: foreign, Metadata: &types.EmailMetadata{}}}, 1<<20)
	require.ErrorIs(t, err, errMailSelectionScope)
	_, err = provider.MailOriginalOwnersBudget(snapshot, int(^uint(0)>>1))
	require.ErrorIs(t, err, errMailSelectionLimit)
	independent := snapshot.(email.MailIndependentSnapshot)
	copy, err := independent.IndependentSnapshot(independent.IndependentSnapshotSize())
	require.NoError(t, err)
	selected, err := provider.SelectMailOriginal(copy)
	require.NoError(t, err)
	require.NotNil(t, selected.ForwardRetained)
	common, err := snapshot.Intersect(snapshot, snapshot.Bytes())
	require.NoError(t, err)
	require.Empty(t, common.(*mailSelectionSnapshot).direct, "packet-local IP evidence cannot move to contributors")

}

func TestSharedMailUnfilteredBudgetPublisherErrorAndLocalGuard(t *testing.T) {
	af := sharedMailFilter(t)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	require.NoError(t, af.UpdateFiltersChecked(nil))
	failure := errors.New("publisher failed")
	incidents, originals := 0, uint64(0)
	provider := NewMailPacketSelectionProvider(af, func(_ capture.PacketInfo, _ *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
		defer release()
		if !guard(&pipeline.PacketEnvelope{}) {
			return sharedMailSelectionRejected
		}
		return failure
	}, func(_ string, n uint64) { incidents++; originals += n })
	info := sharedTLSSelectionPacket(t)
	snapshot, err := provider.SnapshotMailSelection(info, 1<<20)
	require.NoError(t, err)
	budget, err := provider.MailOriginalOwnersBudget(snapshot, 0)
	require.NoError(t, err)
	base, err := mailGroupedBaseBudget(0, int(^uint(0)>>1))
	require.NoError(t, err)
	require.Equal(t, base, budget, "independent empty-policy lifetime is embedded in the retained proof")
	selected, err := provider.SelectMailOriginalOwners(snapshot, nil, budget)
	require.NoError(t, err)
	require.Equal(t, budget, selected.Bytes)
	released := 0
	require.ErrorIs(t, selected.ForwardRetained(info, nil, nil, func() { released++ }), failure)
	require.ErrorIs(t, selected.ForwardRetained(info, nil, func() bool { return false }, func() { released++ }), sharedMailSelectionRejected)
	require.Equal(t, 2, released)
	provider.RecordEmailLoss("analysis-only", 0)
	provider.RecordEmailLoss("unpublished", 2)
	require.Equal(t, 2, incidents)
	require.EqualValues(t, 2, originals)
}

func TestSharedMailCompletedProtocolProjectionAndOriginalOwnership(t *testing.T) {
	for _, protocol := range []string{"SMTP", "POP3", "IMAP"} {
		t.Run(protocol, func(t *testing.T) {
			rule := &management.Filter{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected", Enabled: true}
			af := sharedMailFilter(t, rule)
			info := sharedTLSSelectionPacket(t)
			originalBytes := append([]byte(nil), info.Packet.Data()...)
			calls, releases := 0, 0
			var projected *data.PacketMetadata
			provider := NewMailPacketSelectionProvider(af, func(got capture.PacketInfo, metadata *data.PacketMetadata, guard func(*pipeline.PacketEnvelope) bool, release func()) error {
				defer release()
				require.Same(t, info.Packet, got.Packet, "publisher receives original custody, not reconstructed bytes")
				require.True(t, guard(&pipeline.PacketEnvelope{}))
				projected = metadata
				calls++
				return nil
			}, nil)
			snapshot, err := provider.SnapshotMailSelection(info, 1<<20)
			require.NoError(t, err)
			common, err := snapshot.Intersect(snapshot, snapshot.Bytes())
			require.NoError(t, err)
			selected, err := provider.SelectMailContribution(snapshot, common, &types.EmailMetadata{Subject: "selected"})
			require.NoError(t, err)
			metadata := &data.PacketMetadata{Protocol: protocol, Email: &data.EmailMetadata{Subject: "selected"}}
			require.NoError(t, selected.ForwardRetained(info, metadata, func() bool { return true }, func() { releases++ }))
			require.Equal(t, protocol, projected.Protocol)
			require.Equal(t, "selected", projected.Email.Subject)
			require.NotSame(t, metadata, projected)
			require.Equal(t, originalBytes, info.Packet.Data())
			require.Equal(t, 1, calls)
			require.Equal(t, 1, releases)
		})
	}
}

func TestSharedMailUnprovenFallbacksNeverCallPublisher(t *testing.T) {
	calls := 0
	provider := NewMailPacketSelectionProvider(sharedMailFilter(t), func(capture.PacketInfo, *data.PacketMetadata, func(*pipeline.PacketEnvelope) bool, func()) error {
		calls++
		return nil
	}, nil)
	info := sharedTLSSelectionPacket(t)
	metadata := &data.PacketMetadata{Protocol: "SMTP", Email: &data.EmailMetadata{Subject: "selected"}}
	require.ErrorIs(t, provider.ForwardEmailPacket(info, metadata), errMailCapturedSelectionRequired)
	require.ErrorIs(t, provider.ForwardPacketWithMetadata(info.Packet, metadata, info.Interface, info.LinkType), errMailCapturedSelectionRequired)
	require.Zero(t, calls, "transported metadata cannot manufacture captured predicate authority")
}
