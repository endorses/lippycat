//go:build hunter || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestMailSnapshotBudgetMatchesOwnedRepresentationWithoutAllocation(t *testing.T) {
	h, af, info, _ := mailSelectionFixture(t)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{
		{Id: "sender", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "sender@*", Enabled: true},
		{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "selected-*", Enabled: true},
		{Id: "direct", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "10.0.0.1", Enabled: true},
		{Id: "unmatched-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true},
	}))
	// Decode once before measuring the budget operation itself.
	require.NotNil(t, info.Packet.NetworkLayer())
	bound, err := h.MailSnapshotSelectionBudget(info, 1<<20)
	require.NoError(t, err)
	require.Positive(t, bound)
	snapshot, err := h.SnapshotMailSelection(info, bound)
	require.NoError(t, err)
	require.Equal(t, bound, snapshot.Bytes())
	require.Len(t, snapshot.(*mailSelectionSnapshot).candidates, 2)
	require.Len(t, snapshot.(*mailSelectionSnapshot).direct, 1)
	require.Zero(t, testing.AllocsPerRun(100, func() {
		got, budgetErr := h.MailSnapshotSelectionBudget(info, bound)
		if budgetErr != nil || got != bound {
			panic("snapshot budget changed")
		}
	}))
	_, err = h.MailSnapshotSelectionBudget(info, bound-1)
	require.Error(t, err)
	// The earlier bound is no authority to allocate a larger changed policy.
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{
		{Id: "larger", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "a substantially longer subject selecting expression than before", Enabled: true},
		{Id: "another", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "a-much-longer-address-pattern@example.test", Enabled: true},
		{Id: "third", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "third", Enabled: true},
	}))
	larger, err := h.MailSnapshotSelectionBudget(info, 1<<20)
	require.NoError(t, err)
	require.Greater(t, larger, bound)
	snapshot, err = h.SnapshotMailSelection(info, bound)
	require.Error(t, err)
	require.Nil(t, snapshot)
}
