//go:build hunter || tap || all

package hunter

import (
	"errors"
	"net/netip"
	"strings"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
)

// These immutable definitions are published with the matcher and its predicate
// lifetimes under af.mu. Only HTTP-relevant families need capture snapshots.
type httpSelectionRule struct {
	id, pattern string
	kind        management.FilterType
	lifetime    [32]byte
	address     netip.Addr
	prefix      netip.Prefix
}

func (af *ApplicationFilter) updateHTTPSelectionRulesLocked(filters []*management.Filter) {
	af.httpSelectionRules = nil
	for _, f := range filters {
		if f == nil || !f.Enabled {
			continue
		}
		switch f.Type {
		case management.FilterType_FILTER_HTTP_HOST, management.FilterType_FILTER_HTTP_URL, management.FilterType_FILTER_IP_ADDRESS:
		default:
			continue
		}
		rule := httpSelectionRule{id: strings.Clone(f.Id), kind: f.Type, lifetime: af.selectionFingerprints[f.Id]}
		if f.Type == management.FilterType_FILTER_IP_ADDRESS {
			if prefix, err := netip.ParsePrefix(f.Pattern); err == nil {
				rule.prefix = prefix
			} else if address, err := netip.ParseAddr(f.Pattern); err == nil {
				rule.address = address
			}
		} else {
			if f.Type == management.FilterType_FILTER_HTTP_HOST {
				host, _ := httpcapture.CanonicalSelectionHost(f.Pattern, true)
				rule.pattern = strings.Clone(host)
			} else {
				rule.pattern = strings.Clone(f.Pattern)
			}
		}
		af.httpSelectionRules = append(af.httpSelectionRules, rule)
	}
}

// SetHTTPSelectionEnabled enables only an installed completed-stream selector.
// The default generic packet matcher cannot claim these completed-message fields.
// Deactivation refuses an applicable live HTTP policy instead of losing it.
func (af *ApplicationFilter) SetHTTPSelectionEnabled(enabled bool) error {
	af.admissionMu.Lock()
	defer af.admissionMu.Unlock()
	af.mu.Lock()
	defer af.mu.Unlock()
	if !enabled {
		for _, rule := range af.httpSelectionRules {
			if rule.kind == management.FilterType_FILTER_HTTP_HOST || rule.kind == management.FilterType_FILTER_HTTP_URL {
				return errors.New("cannot disable HTTP selection with active HTTP policy")
			}
		}
	}
	af.httpSelectionEnabled = enabled
	af.policyGeneration++
	return nil
}
func (af *ApplicationFilter) supportsFilterTypeLocked(kind management.FilterType) bool {
	if kind == management.FilterType_FILTER_HTTP_HOST || kind == management.FilterType_FILTER_HTTP_URL {
		return af.httpSelectionEnabled
	}
	return filtering.SupportsCaptureFilterType(kind)
}
