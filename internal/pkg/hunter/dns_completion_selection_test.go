//go:build hunter || tap || all

package hunter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/stretchr/testify/require"
)

func TestSharedDNSCompletionRechecksContinuousContributorAuthority(t *testing.T) {
	for _, ruleType := range []management.FilterType{management.FilterType_FILTER_IP_ADDRESS, management.FilterType_FILTER_DNS_DOMAIN} {
		t.Run(ruleType.String(), func(t *testing.T) {
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			t.Cleanup(af.Close)
			rule := &management.Filter{Id: "selection", Type: ruleType, Pattern: "allowed.test", Enabled: true}
			if ruleType == management.FilterType_FILTER_IP_ADDRESS {
				rule.Pattern = "10.0.0.1"
			}
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
			provider := NewDNSPacketSelectionProvider(af, []string{"allowed.test"}, nil, nil, nil)
			var emitted int
			replaceDuringPreparation := false
			provider.SetDNSTCPCompletionPublisher(func() bool {
				if replaceDuringPreparation {
					require.NoError(t, af.UpdateFiltersChecked(nil))
					require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{rule}))
				}
				return true
			}, func(_ capture.PacketInfo, _ dns.PacketMessage, filtered bool) {
				require.True(t, filtered)
				emitted++
			})
			info := sharedTLSSelectionPacket(t)
			left, err := provider.SnapshotDNSPacket(info, 1<<20)
			require.NoError(t, err)
			right, err := provider.SnapshotDNSPacket(info, 1<<20)
			require.NoError(t, err)
			selection, err := left.Intersect(right, 1<<20)
			require.NoError(t, err)
			allowed := dns.PacketMessage{Wire: sharedDNSSelectionWire(t, "allowed.test")}
			proof, err := provider.SelectDNSMessage(selection, allowed, 1<<20)
			require.NoError(t, err)
			provider.ObserveDNSTCPCompletion(selection, proof, allowed, info)
			require.Equal(t, 1, emitted)
			blocked := dns.PacketMessage{Wire: sharedDNSSelectionWire(t, "blocked.test")}
			noProof, err := provider.SelectDNSMessage(selection, blocked, 1<<20)
			require.NoError(t, err)
			provider.ObserveDNSTCPCompletion(selection, noProof, blocked, info)
			require.Equal(t, 1, emitted, "IP authority cannot bypass the local selector")

			replaceDuringPreparation = true
			provider.ObserveDNSTCPCompletion(selection, proof, allowed, info)
			require.Equal(t, 1, emitted, "re-adding a rule must not revive its completed proof")
			newRight, err := provider.SnapshotDNSPacket(info, 1<<20)
			require.NoError(t, err)
			mixed, err := left.Intersect(newRight, 1<<20)
			require.NoError(t, err)
			mixedProof, err := provider.SelectDNSMessage(mixed, allowed, 1<<20)
			require.NoError(t, err)
			provider.ObserveDNSTCPCompletion(mixed, mixedProof, allowed, info)
			require.Equal(t, 1, emitted, "each contributing original needs the same continuous authority")
		})
	}
}
