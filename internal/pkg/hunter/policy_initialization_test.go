//go:build hunter || tap || all

package hunter

import (
	"net/netip"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestApplicationPolicyAbsentAndExplicitEmptyAuthority(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	packet := mediaScopePacket(t, false, rtpPayloadContainingSIPIdentity())
	check := func(want bool) {
		t.Helper()
		require.Equal(t, want, af.MatchPacket(packet))
		require.Equal(t, []bool{want}, af.MatchBatch([]gopacket.Packet{packet}))
		matched, _, proof := af.MatchPacketWithSelectionProof(packet)
		require.Equal(t, want, matched)
		require.Equal(t, want, len(proof) != 0)
		var observed bool
		require.NoError(t, af.SetAdmissionObserver(func(_ []netip.Prefix, emptyAllowed bool) error { observed = emptyAllowed; return nil }))
		require.Equal(t, want, observed)
	}
	require.False(t, af.IsPolicyInitialized())
	check(false)
	require.Error(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "bad", Enabled: true, Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "bad address"}}))
	require.False(t, af.IsPolicyInitialized())
	check(false)
	require.NoError(t, af.UpdateFiltersChecked(nil))
	require.True(t, af.IsPolicyInitialized())
	check(true)
	_, _, old := af.MatchPacketWithSelectionProof(packet)
	require.NoError(t, af.UpdateFiltersStateChecked(nil, false))
	require.False(t, af.IsPolicyInitialized())
	check(false)
	require.NoError(t, af.UpdateFiltersChecked(nil))
	valid, _ := af.CurrentSelection(old)
	require.False(t, valid, "an absent policy interrupts the empty selecting lifetime")
	check(true)
}

// Existing empty-policy fixtures model a completed registration, not a missing
// authoritative policy. Preserve installed selectors when toggling fallback.
func initializeEmptyPolicyFixture(t *testing.T, af *ApplicationFilter) {
	t.Helper()
	if !af.IsPolicyInitialized() {
		require.NoError(t, af.UpdateFiltersChecked(nil))
	}
}

func TestHTTPOnlySelectingPolicyCannotBecomeRawFallback(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	require.NoError(t, af.SetHTTPSelectionEnabled(true))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "host", Enabled: true, Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "example.test"}}))
	packet := mediaScopePacket(t, false, rtpPayloadContainingSIPIdentity())
	require.False(t, af.MatchPacket(packet))
	require.Equal(t, []bool{false}, af.MatchBatch([]gopacket.Packet{packet}))
	matched, _, proof := af.MatchPacketWithSelectionProof(packet)
	require.False(t, matched)
	require.Empty(t, proof)
	require.NoError(t, af.SetAdmissionObserver(func(prefixes []netip.Prefix, unfiltered bool) error {
		require.Empty(t, prefixes)
		require.False(t, unfiltered)
		return nil
	}))
}
