//go:build hunter || tap || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/stretchr/testify/require"
)

func TestSelectionProofTracksSemanticDefinition(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	packet := mediaScopePacket(t, false, rtpPayloadContainingSIPIdentity())
	filters := []*management.Filter{{Id: "selected", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true, Revision: 1}, {Id: "other", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}}
	af.UpdateFilters(filters)
	matched, ids, proof := af.MatchPacketWithSelectionProof(packet)
	require.True(t, matched)
	require.Contains(t, ids, "selected")
	filters[0].Revision = 2
	filters[0].Description = "renewed lease"
	filters[1].Pattern = "bob"
	af.UpdateFilters(filters)
	valid, currentIDs := af.CurrentSelection(proof)
	require.True(t, valid)
	require.Equal(t, []string{"selected"}, currentIDs)
	filters[0].Pattern = "203.0.113.99"
	af.UpdateFilters(filters)
	valid, _ = af.CurrentSelection(proof)
	require.False(t, valid, "same ID cannot retain prior pattern authority")
	af.UpdateFilters(nil)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	_, _, global := af.MatchPacketWithSelectionProof(packet)
	require.NotEmpty(t, global)
	valid, _ = af.CurrentSelection(global)
	require.True(t, valid)
	af.UpdateFilters(filters)
	valid, _ = af.CurrentSelection(global)
	require.False(t, valid, "old unfiltered selection cannot survive enabling filters")
}

func TestSelectionProofCannotReviveAfterPredicateInterruption(t *testing.T) {
	for _, change := range []string{"removed", "replaced"} {
		t.Run(change, func(t *testing.T) {
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			packet := mediaScopePacket(t, false, rtpPayloadContainingSIPIdentity())
			selected := &management.Filter{Id: "selected", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true}
			af.UpdateFilters([]*management.Filter{selected})
			matched, _, historical := af.MatchPacketWithSelectionProof(packet)
			require.True(t, matched)
			if change == "removed" {
				af.UpdateFilters(nil)
			} else {
				af.UpdateFilters([]*management.Filter{{Id: selected.Id, Type: selected.Type, Pattern: "203.0.113.99", Enabled: true}})
			}
			af.UpdateFilters([]*management.Filter{selected})
			valid, ids := af.CurrentSelection(historical)
			require.False(t, valid, "restoring identical text cannot authorize historical bytes")
			require.Empty(t, ids)
			matched, _, current := af.MatchPacketWithSelectionProof(packet)
			require.True(t, matched)
			valid, ids = af.CurrentSelection(current)
			require.True(t, valid)
			require.Equal(t, []string{selected.Id}, ids)
		})
	}
}

func TestUnfilteredSelectionHasContinuousLifetime(t *testing.T) {
	for _, interruption := range []string{"deny", "selector"} {
		t.Run(interruption, func(t *testing.T) {
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			af.SetNoFilterPolicy(NoFilterPolicyAllow)
			packet := mediaScopePacket(t, false, rtpPayloadContainingSIPIdentity())
			_, _, historical := af.MatchPacketWithSelectionProof(packet)
			require.NotEmpty(t, historical)
			af.UpdateFilters(nil)
			af.SetNoFilterPolicy(NoFilterPolicyAllow)
			valid, _ := af.CurrentSelection(historical)
			require.True(t, valid, "equivalent empty policy preserves its lifetime")
			if interruption == "deny" {
				af.SetNoFilterPolicy(NoFilterPolicyDeny)
				af.SetNoFilterPolicy(NoFilterPolicyAllow)
			} else {
				af.UpdateFilters([]*management.Filter{{Id: "new", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true}})
				af.UpdateFilters(nil)
			}
			valid, _ = af.CurrentSelection(historical)
			require.False(t, valid, "an interrupted allow policy cannot revive historical bytes")
			matched, _, current := af.MatchPacketWithSelectionProof(packet)
			require.True(t, matched)
			valid, _ = af.CurrentSelection(current)
			require.True(t, valid)
		})
	}
}

func TestSelectionProofCannotCrossMatcherLifetimes(t *testing.T) {
	first, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	second, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	first.SetNoFilterPolicy(NoFilterPolicyAllow)
	second.SetNoFilterPolicy(NoFilterPolicyAllow)
	packet := mediaScopePacket(t, false, rtpPayloadContainingSIPIdentity())
	filters := []*management.Filter{{Id: "selected", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true}}
	_, _, unfiltered := first.MatchPacketWithSelectionProof(packet)
	require.NotEmpty(t, unfiltered)
	valid, _ := second.CurrentSelection(unfiltered)
	require.False(t, valid)
	first.UpdateFilters(filters)
	second.UpdateFilters(filters)
	_, _, historical := first.MatchPacketWithSelectionProof(packet)
	valid, _ = second.CurrentSelection(historical)
	require.False(t, valid, "ordinary evidence cannot be restored as authority in another matcher")
}

func TestSelectionProofRetainsOnlyUninterruptedOriginalMatches(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	first := &management.Filter{Id: "first", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true}
	second := &management.Filter{Id: "second", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.20", Enabled: true}
	af.UpdateFilters([]*management.Filter{first, second})
	// Model a retained product selected by two independent original predicates.
	proof := capturepolicy.FilterSelectionProof{"first": af.selectionFingerprints["first"], "second": af.selectionFingerprints["second"]}
	af.UpdateFilters([]*management.Filter{second})
	af.UpdateFilters([]*management.Filter{first, second})
	valid, ids := af.CurrentSelection(proof)
	require.True(t, valid)
	require.Equal(t, []string{"second"}, ids, "the still-valid original predicate survives without resurrecting the removed ID")
}
