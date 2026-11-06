//go:build hunter || tap || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestApplicationPolicyDefaultsDenyAndBPFHasNoApplicationIdentity(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	packet := mediaScopePacket(t, false, []byte("opaque"))
	require.False(t, af.MatchPacket(packet))
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	initializeEmptyPolicyFixture(t, af)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "capture", Type: management.FilterType_FILTER_BPF, Pattern: "udp", Enabled: true}}))
	matched, ids, proof := af.MatchPacketWithSelectionProof(packet)
	require.True(t, matched)
	require.Empty(t, ids, "capture restrictions do not supply an application identity")
	require.Len(t, proof, 1)
	require.Contains(t, proof, unfilteredSelection)
	valid, _ := af.CurrentSelection(proof)
	require.True(t, valid)
	af.SetNoFilterPolicy(NoFilterPolicyDeny)
	valid, _ = af.CurrentSelection(proof)
	require.False(t, valid)
	require.False(t, af.MatchPacket(packet))
}

func TestApplicationPolicyProjectionPreservesOnlyContinuousEligibleEvidence(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	require.NoError(t, af.SetSourceID("edge-a"))
	packet := mediaScopePacket(t, false, []byte("opaque"))
	rule := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true, TargetHunters: []string{"edge-a"}}
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
	matched, ids, proof := af.MatchPacketWithSelectionProof(packet)
	require.True(t, matched)
	require.Equal(t, []string{"ip"}, ids)
	require.NoError(t, af.SetSourceID("edge-a"))
	require.Error(t, af.SetSourceID("edge-b"))
	// Another producer joining the target list does not interrupt this source.
	renewed := proto.Clone(rule).(*management.Filter)
	renewed.TargetHunters = []string{"edge-b", "edge-a"}
	renewed.Description = "updated operator note"
	renewed.Revision = 2
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{renewed}))
	valid, _ := af.CurrentSelection(proof)
	require.True(t, valid)
	for _, changed := range []func(*management.Filter){
		func(f *management.Filter) { f.TargetHunters = []string{"edge-b"} },
		func(f *management.Filter) { f.Enabled = false },
		func(f *management.Filter) { f.TargetHunters = []string{"edge-*"} },
	} {
		withdrawn := proto.Clone(rule).(*management.Filter)
		changed(withdrawn)
		require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{withdrawn}))
		valid, _ = af.CurrentSelection(proof)
		require.False(t, valid)
		require.False(t, af.MatchPacket(packet))
		require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
		valid, _ = af.CurrentSelection(proof)
		require.False(t, valid, "reintroduction must never revive the withdrawn evidence")
		_, _, proof = af.MatchPacketWithSelectionProof(packet)
	}
}

func TestRejectedApplicationCandidatePreservesMatcherAndProof(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	packet := mediaScopePacket(t, false, []byte("opaque"))
	rule := &management.Filter{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true}
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
	_, _, originalProof := af.MatchPacketWithSelectionProof(packet)
	for _, candidate := range [][]*management.Filter{
		{rule, {Id: "ip", Type: rule.Type, Pattern: "198.51.100.20", Enabled: true}},
		{rule, {Id: "malformed", Type: rule.Type, Pattern: "192.0.*.*", Enabled: true}},
		{rule, {Id: "unsupported", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "example.test", Enabled: true}},
		{rule, nil},
	} {
		require.Error(t, af.UpdateFiltersChecked(candidate))
		matched, ids, proof := af.MatchPacketWithSelectionProof(packet)
		require.True(t, matched)
		require.Equal(t, []string{"ip"}, ids)
		require.Equal(t, capturepolicy.FilterSelectionProof(originalProof), proof)
	}
	// Desired dormant unsupported rules cannot turn into positive selection.
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "future", Type: management.FilterType(10000), Enabled: false}}))
	require.False(t, af.MatchPacket(packet))
}

func TestUnknownApplicationSourceCannotInheritTargetedPolicy(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.10", Enabled: true, TargetHunters: []string{"edge-a"}}}))
	require.False(t, af.MatchPacket(mediaScopePacket(t, false, []byte("opaque"))))
}
