//go:build hunter || tap || all

package hunter

import (
	"net/netip"
	"strings"

	"github.com/endorses/lippycat/api/gen/management"
)

// tlsSelectionRule is a detached captured-predicate definition. Its lifetime is
// published with the same matcher generation as packet-local TLS selection.
type tlsSelectionRule struct {
	id, pattern string
	kind        management.FilterType
	lifetime    [32]byte
	address     netip.Addr
	prefix      netip.Prefix
}

func (af *ApplicationFilter) updateTLSSelectionRulesLocked(filters []*management.Filter) {
	af.tlsSelectionRules = nil
	for _, f := range filters {
		if f == nil || !f.Enabled {
			continue
		}
		switch f.Type {
		case management.FilterType_FILTER_IP_ADDRESS, management.FilterType_FILTER_TLS_SNI, management.FilterType_FILTER_TLS_JA3, management.FilterType_FILTER_TLS_JA3S, management.FilterType_FILTER_TLS_JA4:
		default:
			continue
		}
		rule := tlsSelectionRule{id: strings.Clone(f.Id), kind: f.Type, lifetime: af.selectionFingerprints[f.Id]}
		switch f.Type {
		case management.FilterType_FILTER_IP_ADDRESS:
			if prefix, err := netip.ParsePrefix(f.Pattern); err == nil {
				rule.prefix = prefix
			} else if address, err := netip.ParseAddr(f.Pattern); err == nil {
				rule.address = address
			}
		case management.FilterType_FILTER_TLS_JA3, management.FilterType_FILTER_TLS_JA3S:
			rule.pattern = strings.Clone(strings.ToLower(strings.TrimSpace(f.Pattern)))
		case management.FilterType_FILTER_TLS_JA4:
			rule.pattern = strings.Clone(strings.TrimSpace(f.Pattern))
		default:
			rule.pattern = strings.Clone(f.Pattern)
		}
		af.tlsSelectionRules = append(af.tlsSelectionRules, rule)
	}
}
