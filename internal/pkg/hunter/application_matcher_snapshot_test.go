//go:build hunter || tap || all

package hunter

import (
	"fmt"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/ahocorasick"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func matcherSnapshotSIPPacket(t *testing.T, user string) gopacket.Packet {
	t.Helper()
	return mediaScopePacket(t, false, []byte(fmt.Sprintf("INVITE sip:peer@example.test SIP/2.0\r\nFrom: <sip:%s@example.test>\r\nTo: <sip:peer@example.test>\r\nCall-ID: matcher-snapshot\r\nContent-Length: 0\r\n\r\n", user)))
}

func TestApplicationMatcherSnapshotCannotAttributeOldPatternsToNewIDs(t *testing.T) {
	for _, backend := range []string{"cpu", "cpu-simd"} {
		for _, family := range []struct {
			name                                     string
			kind                                     management.FilterType
			oldPattern, newPattern, oldUser, newUser string
		}{
			{"SIP user", management.FilterType_FILTER_SIP_USER, "old-alice", "new-bob", "old-alice", "new-bob"},
			{"wildcard phone after exact phone", management.FilterType_FILTER_PHONE_NUMBER, "*555111", "*555222", "1555111", "1555222"},
			{"SIP URI", management.FilterType_FILTER_SIP_URI, "old-alice@example.test", "new-bob@example.test", "old-alice", "new-bob"},
		} {
			t.Run(backend+"/"+family.name, func(t *testing.T) {
				af, err := NewApplicationFilter(&gpuaccel.GPUConfig{Enabled: backend != "cpu", Backend: backend, PatternAlgorithm: gpuaccel.PatternAlgorithmAhoCorasick, MaxBatchSize: 8})
				require.NoError(t, err)
				t.Cleanup(af.Close)
				if backend == "cpu-simd" {
					require.True(t, af.enabled, "exercise the synchronous accelerated backend")
				}
				// An exact phone preceding the wildcard reserves a positional slot while
				// the compiled AC matcher contains only the wildcard phone's entry.
				fixed := &management.Filter{Id: "unmatched-exact-phone", Enabled: true, Type: management.FilterType_FILTER_PHONE_NUMBER, Pattern: "1234567890"}
				current := &management.Filter{Id: "old-ID", Enabled: true, Type: family.kind, Pattern: family.oldPattern}
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{fixed, current}))
				oldPacket := matcherSnapshotSIPPacket(t, family.oldUser)
				newPacket := matcherSnapshotSIPPacket(t, family.newUser)
				matched, ids, oldProof := af.MatchPacketWithSelectionProof(oldPacket)
				require.True(t, matched)
				require.Equal(t, []string{"old-ID"}, ids)
				require.Len(t, oldProof, 1)
				matcher := af.acMatcher
				if family.kind == management.FilterType_FILTER_SIP_URI {
					matcher = af.sipURIMatcher
				}
				if family.kind == management.FilterType_FILTER_PHONE_NUMBER {
					matcher = af.phoneACMatcher
				}
				require.Equal(t, ahocorasick.AlgorithmAhoCorasick, matcher.GetSelectedAlgorithm(), "precondition: an existing automaton must be replaced")
				next := &management.Filter{Id: "new-ID", Enabled: true, Type: family.kind, Pattern: family.newPattern}
				require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{fixed, next}))
				matched, ids, proof := af.MatchPacketWithSelectionProof(oldPacket)
				require.False(t, matched, "removed text must never acquire the replacement's positional ID or lifetime")
				require.Empty(t, ids)
				require.Empty(t, proof)
				valid, _ := af.CurrentSelection(oldProof)
				require.False(t, valid)
				matched, ids, proof = af.MatchPacketWithSelectionProof(newPacket)
				require.True(t, matched)
				require.Equal(t, []string{"new-ID"}, ids)
				valid, currentIDs := af.CurrentSelection(proof)
				require.True(t, valid)
				require.Equal(t, []string{"new-ID"}, currentIDs)
				require.Equal(t, []bool{false, true}, af.MatchBatch([]gopacket.Packet{oldPacket, newPacket}))
				require.Equal(t, ahocorasick.AlgorithmAhoCorasick, af.acMatcher.GetAlgorithm())
				require.Equal(t, ahocorasick.AlgorithmAhoCorasick, af.sipURIMatcher.GetAlgorithm())
			})
		}
	}
}

func TestApplicationMatcherSnapshotClearsPreviousAutomatonWhenAutoChoosesLinear(t *testing.T) {
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	filters := make([]*management.Filter, 0, ahocorasick.AutoThreshold)
	for i := range ahocorasick.AutoThreshold {
		filters = append(filters, &management.Filter{Id: fmt.Sprintf("old-%d", i), Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: fmt.Sprintf("old-%d", i)})
	}
	require.NoError(t, af.UpdateFiltersChecked(filters))
	require.Equal(t, ahocorasick.AlgorithmAhoCorasick, af.acMatcher.GetSelectedAlgorithm())
	oldPacket := matcherSnapshotSIPPacket(t, "old-0")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "new-ID", Enabled: true, Type: management.FilterType_FILTER_SIP_USER, Pattern: "new-bob"}}))
	require.Equal(t, ahocorasick.AlgorithmAuto, af.acMatcher.GetAlgorithm())
	require.Equal(t, ahocorasick.AlgorithmLinear, af.acMatcher.GetSelectedAlgorithm())
	matched, ids, proof := af.MatchPacketWithSelectionProof(oldPacket)
	require.False(t, matched)
	require.Empty(t, ids)
	require.Empty(t, proof)
	require.True(t, af.MatchPacket(matcherSnapshotSIPPacket(t, "new-bob")))
}
