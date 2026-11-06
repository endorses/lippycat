//go:build hunter || all

package hunter

import (
	"net/netip"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func httpEventSelectionFixture(t *testing.T) (*Hunter, *ApplicationFilter, httpEventSelector) {
	t.Helper()
	af, err := NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	require.NoError(t, af.SetSourceID("event-edge"))
	require.NoError(t, af.SetHTTPSelectionEnabled(true))
	h := &Hunter{applicationFilter: af, filterManager: filtering.New("event-edge", nil, nil)}
	return h, af, httpEventSelector{hunter: h}
}

func TestHTTPEventSelectionTypedRemotePredicates(t *testing.T) {
	for _, tc := range []struct {
		name, pattern       string
		kind                management.FilterType
		metadata            types.HTTPMetadata
		source, destination string
		want                bool
	}{
		{name: "canonical host", kind: management.FilterType_FILTER_HTTP_HOST, pattern: "EXAMPLE.test", metadata: types.HTTPMetadata{Host: "Example.TEST.:8080"}, want: true},
		{name: "empty host wildcard", kind: management.FilterType_FILTER_HTTP_HOST, pattern: "*", want: false},
		{name: "empty URL wildcard", kind: management.FilterType_FILTER_HTTP_URL, pattern: "*", want: false},
		{name: "escaped URL", kind: management.FilterType_FILTER_HTTP_URL, pattern: "/%2Fsecret?Key=Value", metadata: types.HTTPMetadata{Path: "/%2Fsecret", QueryString: "Key=Value"}, want: true},
		{name: "escaped URL case", kind: management.FilterType_FILTER_HTTP_URL, pattern: "/%2fsecret*", metadata: types.HTTPMetadata{Path: "/%2Fsecret"}, want: false},
		{name: "query case", kind: management.FilterType_FILTER_HTTP_URL, pattern: "/secret?key=value", metadata: types.HTTPMetadata{Path: "/secret", QueryString: "Key=Value"}, want: false},
		{name: "CIDR destination", kind: management.FilterType_FILTER_IP_ADDRESS, pattern: "192.0.2.0/24", source: "198.51.100.1", destination: "192.0.2.9", want: true},
		{name: "mapped source", kind: management.FilterType_FILTER_IP_ADDRESS, pattern: "192.0.2.1", source: "::ffff:192.0.2.1", want: true},
		{name: "missing endpoints", kind: management.FilterType_FILTER_IP_ADDRESS, pattern: "192.0.2.1", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, af, selector := httpEventSelectionFixture(t)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("selected", tc.kind, tc.pattern)}))
			input := eventanalysis.HTTPMessageSelectionInput{Metadata: &tc.metadata}
			if tc.source != "" {
				input.Source = netip.MustParseAddr(tc.source)
			}
			if tc.destination != "" {
				input.Destination = netip.MustParseAddr(tc.destination)
			}
			require.Equal(t, tc.want, selector.MatchHTTPMessage(input))
		})
	}
}

func TestHTTPEventSelectionLocalConjunctionAndCurrentMatcher(t *testing.T) {
	_, af, selector := httpEventSelectionFixture(t)
	selector.local = httpcapture.NewContentFilter(httpcapture.ContentFilterConfig{Methods: []string{"GET"}, StatusCodes: []string{"2xx"}})
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("host", management.FilterType_FILTER_HTTP_HOST, "selected.test"), httpSelectionFilter("url", management.FilterType_FILTER_HTTP_URL, "/allowed")}))
	metadata := &types.HTTPMetadata{Type: "response", Method: "GET", Host: "other.test", Path: "/allowed", StatusCode: 200}
	input := eventanalysis.HTTPMessageSelectionInput{Metadata: metadata}
	require.True(t, selector.MatchHTTPMessage(input), "remote alternatives are OR while local groups are AND")
	metadata.Method = "POST"
	require.False(t, selector.MatchHTTPMessage(input), "positive remote match cannot bypass local selector")
	metadata.Method = "GET"
	metadata.StatusCode = 0
	require.False(t, selector.MatchHTTPMessage(input), "unavailable response status cannot satisfy a positive local selector")
	metadata.StatusCode = 200
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{httpSelectionFilter("url", management.FilterType_FILTER_HTTP_URL, "/replacement")}))
	require.False(t, selector.MatchHTTPMessage(input), "changed current predicates replace previous message selection")
	metadata.Path = "/replacement"
	require.True(t, selector.MatchHTTPMessage(input))
}

func TestHTTPEventSelectionRequiresConcreteCapabilityAndApplicablePolicy(t *testing.T) {
	_, af, selector := httpEventSelectionFixture(t)
	input := eventanalysis.HTTPMessageSelectionInput{Metadata: &types.HTTPMetadata{Type: "request", Method: "GET", Path: "/"}}
	require.False(t, selector.MatchHTTPMessage(input), "no-filter deny remains closed")
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	require.False(t, selector.MatchHTTPMessage(input), "configured allow cannot initialize absent HTTP selection authority")
	initializeEmptyPolicyFixture(t, af)
	require.True(t, selector.MatchHTTPMessage(input))
	require.False(t, selector.MatchHTTPMessage(eventanalysis.HTTPMessageSelectionInput{}), "unknown metadata never becomes a wildcard match")
	require.NoError(t, af.SetHTTPSelectionEnabled(false))
	require.False(t, selector.MatchHTTPMessage(input), "generic matcher does not claim HTTP capability")
	require.NoError(t, af.SetHTTPSelectionEnabled(true))
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "dns", Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: "*", Enabled: true}}))
	require.False(t, selector.MatchHTTPMessage(input), "unrelated active policy is not empty-policy allow")
	require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "other-source", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "blocked.test", Enabled: true, TargetHunters: []string{"other-edge"}}}))
	require.True(t, selector.MatchHTTPMessage(input), "only applicable source selectors restrict this source")
	require.False(t, (httpEventSelector{}).MatchHTTPMessage(input))
}

func TestHTTPEventSelectionCaptureLeaseCannotBeBypassed(t *testing.T) {
	h, af, selector := httpEventSelectionFixture(t)
	af.SetNoFilterPolicy(NoFilterPolicyAllow)
	initializeEmptyPolicyFixture(t, af)
	config, _ := policyfixture.Config(t)
	config.Owner = "li"
	config = policyfixture.Encrypted(t, config)
	config.SigningKeyFile = ""
	require.NoError(t, h.filterManager.InitializeSharedPolicy(config, []string{"http_host"}))
	t.Cleanup(func() { require.NoError(t, h.filterManager.CloseSharedPolicy()) })
	require.False(t, selector.MatchHTTPMessage(eventanalysis.HTTPMessageSelectionInput{Metadata: &types.HTTPMetadata{Type: "request", Method: "GET", Path: "/"}}), "physical source and matching content cannot grant a missing capture lease")
}
