//go:build hunter || tap || all

package hunter

import (
	"net/netip"
	"strings"

	"github.com/endorses/lippycat/api/gen/management"
)

// These immutable definitions are published with the matcher and its predicate
// lifetimes under af.mu. Only SMTP-relevant families need capture snapshots.
type mailSelectionRule struct {
	id, pattern string
	kind        management.FilterType
	lifetime    [32]byte
	address     netip.Addr
	prefix      netip.Prefix
}

func (af *ApplicationFilter) updateMailSelectionRulesLocked(filters []*management.Filter) {
	af.mailSelectionRules = nil
	for _, f := range filters {
		if f == nil || !f.Enabled {
			continue
		}
		switch f.Type {
		case management.FilterType_FILTER_EMAIL_ADDRESS, management.FilterType_FILTER_EMAIL_SUBJECT, management.FilterType_FILTER_IP_ADDRESS:
		default:
			continue
		}
		rule := mailSelectionRule{id: strings.Clone(f.Id), kind: f.Type, lifetime: af.selectionFingerprints[f.Id]}
		if f.Type == management.FilterType_FILTER_IP_ADDRESS {
			if prefix, err := netip.ParsePrefix(f.Pattern); err == nil {
				rule.prefix = prefix
			} else if address, err := netip.ParseAddr(f.Pattern); err == nil {
				rule.address = address
			}
		} else {
			rule.pattern = strings.Clone(f.Pattern)
		}
		af.mailSelectionRules = append(af.mailSelectionRules, rule)
	}
}
