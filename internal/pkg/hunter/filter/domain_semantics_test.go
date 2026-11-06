//go:build hunter || tap || all

package filter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestDNSAndSNIMatchersShareDomainSemantics(t *testing.T) {
	for _, tc := range []struct {
		pattern, hostname string
		want              bool
	}{
		{"EXAMPLE.test.", "example.TEST", true},
		{"example.test", "EXAMPLE.test.", true},
		{"*.example.test.", "one.two.example.test.", true},
		{"*.example.test", "example.test.", false},
		{"a*b*c.", "abcc.", true},
		{"Ä.example.", "ä.example", false},
		{".", ".", false},
		{"*", ".", false},
	} {
		t.Run(tc.pattern+"/"+tc.hostname, func(t *testing.T) {
			dns := NewDNSMatcher()
			dns.UpdateFilters([]*management.Filter{{Id: "dns", Enabled: true, Type: management.FilterType_FILTER_DNS_DOMAIN, Pattern: tc.pattern}})
			tls := NewTLSMatcher()
			tls.UpdateFilters([]*management.Filter{{Id: "sni", Enabled: true, Type: management.FilterType_FILTER_TLS_SNI, Pattern: tc.pattern}})
			for _, match := range []func(string) (bool, []string){dns.MatchString, dns.MatchDomain, tls.MatchSNI} {
				matched, ids := match(tc.hostname)
				require.Equal(t, tc.want, matched)
				if tc.want {
					require.Len(t, ids, 1)
				} else {
					require.Empty(t, ids)
				}
			}
			matched, ids := tls.MatchTLSHandshake(tc.hostname, "", "", "")
			require.Equal(t, tc.want, matched)
			if tc.want {
				require.Equal(t, []string{"sni"}, ids)
			} else {
				require.Empty(t, ids)
			}
		})
	}
}
