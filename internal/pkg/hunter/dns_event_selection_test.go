//go:build hunter || all

package hunter

import (
	"net/netip"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/stretchr/testify/require"
)

func dnsEventSelectorFixture(t *testing.T) (*Hunter, *ApplicationFilter, dnsEventSelector) {
	t.Helper()
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	require.NoError(t, af.SetSourceID("dns-edge"))
	h := &Hunter{config: dnsEventHunterConfig(), applicationFilter: af, filterManager: filtering.New("dns-edge", nil, nil)}
	return h, af, dnsEventSelector{hunter: h}
}
func dnsEventInput() eventanalysis.DNSMessageSelectionInput {
	return eventanalysis.DNSMessageSelectionInput{Metadata: &data.DNSMetadata{QueryName: "first.test"}, Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("198.51.100.53"), SourcePort: 42000, DestinationPort: 18053, Transport: "tcp"}
}
func TestDNSEventSelectionAllValidatedNamesAndCapturedIP(t *testing.T) {
	for _, tc := range []struct {
		name    string
		kind    management.FilterType
		pattern string
		domains []string
		want    bool
	}{
		{"laterquestion", management.FilterType_FILTER_DNS_DOMAIN, "selected.test", []string{"first.test", "SeLeCtEd.TeSt"}, true}, {"answerowner", management.FilterType_FILTER_DNS_DOMAIN, "owner.test", []string{"query.test", "owner.test"}, true}, {"CNAMEtarget", management.FilterType_FILTER_DNS_DOMAIN, "*.selected.test", []string{"alias.test", "target.selected.test"}, true}, {"missingnames", management.FilterType_FILTER_DNS_DOMAIN, "*", nil, false}, {"emptyname", management.FilterType_FILTER_DNS_DOMAIN, "*", []string{""}, false}, {"differentdomain", management.FilterType_FILTER_DNS_DOMAIN, "blocked.test", []string{"selected.test"}, false}, {"directsource", management.FilterType_FILTER_IP_ADDRESS, "192.0.2.1", nil, true}, {"destinationCIDR", management.FilterType_FILTER_IP_ADDRESS, "198.51.100.0/24", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, af, selector := dnsEventSelectorFixture(t)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("selected", tc.kind, tc.pattern)}))
			in := dnsEventInput()
			in.Domains = tc.domains
			require.Equal(t, tc.want, selector.MatchDNSMessage(in))
		})
	}
}
func TestDNSEventSelectionCurrentApplicablePolicyAndUnavailableFields(t *testing.T) {
	h, af, s := dnsEventSelectorFixture(t)
	in := dnsEventInput()
	in.Domains = []string{"selected.test"}
	require.False(t, s.MatchDNSMessage(in))
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	initializeEmptyPolicyFixture(t, af)
	require.True(t, s.MatchDNSMessage(in))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("domain", management.FilterType_FILTER_DNS_DOMAIN, "selected.test")}))
	require.True(t, s.MatchDNSMessage(in))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("domain", management.FilterType_FILTER_DNS_DOMAIN, "replacement.test")}))
	require.False(t, s.MatchDNSMessage(in))
	in.Domains = []string{"replacement.test"}
	require.True(t, s.MatchDNSMessage(in))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("unrelated", management.FilterType_FILTER_TLS_SNI, "*")}))
	require.False(t, s.MatchDNSMessage(in), "unrelated policy is not empty-policy allow")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "other", Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: "blocked.test", Enabled: true, TargetHunters: []string{"other-edge"}}}))
	require.True(t, s.MatchDNSMessage(in))
	in.Metadata = nil
	require.False(t, s.MatchDNSMessage(in))
	in = dnsEventInput()
	in.DestinationPort = 53
	require.False(t, s.MatchDNSMessage(in))
	in = dnsEventInput()
	h.config.DNSEvents.UDPOnly = true
	require.False(t, s.MatchDNSMessage(in))
	in.Transport = "udp"
	require.True(t, s.MatchDNSMessage(in))
	in.Transport = "unknown"
	require.False(t, s.MatchDNSMessage(in))
	h.config.DNSEvents = nil
	require.False(t, s.MatchDNSMessage(dnsEventInput()))
	require.False(t, (dnsEventSelector{}).MatchDNSMessage(dnsEventInput()))
}
func TestDNSEventSelectionRequiresCurrentCaptureLease(t *testing.T) {
	h, af, s := dnsEventSelectorFixture(t)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	initializeEmptyPolicyFixture(t, af)
	cfg, _ := policyfixture.Config(t)
	cfg.Owner = "li"
	cfg = policyfixture.Encrypted(t, cfg)
	cfg.SigningKeyFile = ""
	require.NoError(t, h.filterManager.InitializeSharedPolicy(cfg, []string{"dns_domain"}))
	t.Cleanup(func() { require.NoError(t, h.filterManager.CloseSharedPolicy()) })
	require.False(t, s.MatchDNSMessage(dnsEventInput()), "matching message and physical epoch cannot supply missing capture authority")
}
