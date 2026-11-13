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

func tlsEventSelectorFixture(t *testing.T) (*Hunter, *ApplicationFilter, tlsEventSelector) {
	t.Helper()
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	require.NoError(t, af.SetSourceID("tls-edge"))
	h := &Hunter{config: tlsEventHunterConfig(), applicationFilter: af, filterManager: filtering.New("tls-edge", nil, nil)}
	return h, af, tlsEventSelector{hunter: h}
}
func tlsEventInput() eventanalysis.TLSMessageSelectionInput {
	return eventanalysis.TLSMessageSelectionInput{Metadata: &data.TLSMetadata{HandshakeType: "ClientHello", Sni: "selected.test", Ja3: "0123456789abcdef0123456789abcdef", Ja4: "t13d1516h2_8daaf6152771_02713d6af862"}, Source: netip.MustParseAddr("192.0.2.1"), Destination: netip.MustParseAddr("198.51.100.1"), SourcePort: 42000, DestinationPort: 18443}
}
func TestTLSEventSelectionCompleteFieldsIPAndCurrentPolicy(t *testing.T) {
	for _, tc := range []struct {
		name    string
		kind    management.FilterType
		pattern string
		change  func(*data.TLSMetadata)
		want    bool
	}{
		{"SNI", management.FilterType_FILTER_TLS_SNI, "*.test", nil, true},
		{"JA3", management.FilterType_FILTER_TLS_JA3, "0123456789abcdef0123456789abcdef", nil, true},
		{"JA4", management.FilterType_FILTER_TLS_JA4, "t13d1516h2_8daaf6152771_02713d6af862", nil, true},
		{"JA3S", management.FilterType_FILTER_TLS_JA3S, "fedcba9876543210fedcba9876543210", func(m *data.TLSMetadata) {
			m.HandshakeType = "ServerHello"
			m.Ja3S = "fedcba9876543210fedcba9876543210"
		}, true},
		{"retry", management.FilterType_FILTER_TLS_JA3S, "fedcba9876543210fedcba9876543210", func(m *data.TLSMetadata) {
			m.HandshakeType = "HelloRetryRequest"
			m.Ja3S = "fedcba9876543210fedcba9876543210"
		}, true},
		{"missing", management.FilterType_FILTER_TLS_SNI, "*", func(m *data.TLSMetadata) { m.Sni = "" }, false},
		{"other", management.FilterType_FILTER_DNS_DOMAIN, "*", nil, false},
		{"IP", management.FilterType_FILTER_IP_ADDRESS, "192.0.2.1", nil, true},
		{"CIDR", management.FilterType_FILTER_IP_ADDRESS, "198.51.100.0/24", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, af, s := tlsEventSelectorFixture(t)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("selected", tc.kind, tc.pattern)}))
			in := tlsEventInput()
			if tc.change != nil {
				tc.change(in.Metadata)
			}
			require.Equal(t, tc.want, s.MatchTLSMessage(in))
		})
	}
	h, af, s := tlsEventSelectorFixture(t)
	in := tlsEventInput()
	require.False(t, s.MatchTLSMessage(in))
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	initializeEmptyPolicyFixture(t, af)
	require.True(t, s.MatchTLSMessage(in))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("SNI", management.FilterType_FILTER_TLS_SNI, "selected.test")}))
	require.True(t, s.MatchTLSMessage(in))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("SNI", management.FilterType_FILTER_TLS_SNI, "replacement.test")}))
	require.False(t, s.MatchTLSMessage(in))
	in.Metadata.Sni = "replacement.test"
	require.True(t, s.MatchTLSMessage(in))
	in.DestinationPort = 443
	require.False(t, s.MatchTLSMessage(in))
	in = tlsEventInput()
	in.Metadata.HandshakeType = "Handshake"
	require.False(t, s.MatchTLSMessage(in))
	in = tlsEventInput()
	in.Metadata = nil
	require.False(t, s.MatchTLSMessage(in))
	h.config.TLSEvents = nil
	require.False(t, s.MatchTLSMessage(tlsEventInput()))
	require.False(t, (tlsEventSelector{}).MatchTLSMessage(tlsEventInput()))
}
func TestTLSEventSelectionRequiresCurrentCaptureAuthority(t *testing.T) {
	h, af, s := tlsEventSelectorFixture(t)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	initializeEmptyPolicyFixture(t, af)
	cfg, _ := policyfixture.Config(t)
	cfg.Owner = "li"
	cfg = policyfixture.Encrypted(t, cfg)
	cfg.SigningKeyFile = ""
	require.NoError(t, h.filterManager.InitializeSharedPolicy(cfg, []string{"tls_sni"}))
	t.Cleanup(func() { require.NoError(t, h.filterManager.CloseSharedPolicy()) })
	require.False(t, s.MatchTLSMessage(tlsEventInput()), "completed metadata cannot grant missing capture authority")
}
