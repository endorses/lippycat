//go:build hunter || tap || all

package hunter

import (
	"net/netip"
	"strings"

	"github.com/endorses/lippycat/api/gen/management"
)

// Captured DNS candidates share the matcher's immutable predicate lifetimes.
// Packet-local IP matches remain independent of completed message predicates.
type dnsSelectionRule struct {
	id, pattern string
	kind        management.FilterType
	lifetime    [32]byte
	address     netip.Addr
	prefix      netip.Prefix
}

func (af *ApplicationFilter) updateDNSSelectionRulesLocked(filters []*management.Filter) {
	af.dnsSelectionRules = nil
	for _, f := range filters {
		if f == nil || !f.Enabled {
			continue
		}
		if f.Type != management.FilterType_FILTER_DNS_DOMAIN && f.Type != management.FilterType_FILTER_IP_ADDRESS {
			continue
		}
		rule := dnsSelectionRule{id: strings.Clone(f.Id), kind: f.Type, lifetime: af.selectionFingerprints[f.Id]}
		if f.Type == management.FilterType_FILTER_IP_ADDRESS {
			if prefix, err := netip.ParsePrefix(f.Pattern); err == nil {
				rule.prefix = prefix
			} else if address, err := netip.ParseAddr(f.Pattern); err == nil {
				rule.address = address
			}
		} else {
			rule.pattern = strings.Clone(f.Pattern)
		}
		af.dnsSelectionRules = append(af.dnsSelectionRules, rule)
	}
}
