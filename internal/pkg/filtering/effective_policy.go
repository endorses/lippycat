package filtering

import (
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/endorses/lippycat/api/gen/management"
	"google.golang.org/protobuf/proto"
)

var ErrEffectivePolicy = errors.New("invalid effective capture policy")

// CapturePolicyOptions identifies the concrete producer receiving capture
// policy. Central-only selectors are validated by their central consumer;
// IncludeLocalOnly is reserved for selectors actually installed in local capture.
type CapturePolicyOptions struct {
	SourceID         string
	IncludeLocalOnly bool
	Supports         func(management.FilterType) bool
}

// DeduplicateFilterDefinitions detaches a complete desired candidate before a
// caller places it in a map. Conflicting IDs cannot be resolved by input order.
// Target list ordering does not change a definition's meaning.
func DeduplicateFilterDefinitions(filters []*management.Filter) ([]*management.Filter, error) {
	if len(filters) > MaxManagedFilters {
		return nil, ErrEffectivePolicy
	}
	seen := make(map[string]*management.Filter, len(filters))
	result := make([]*management.Filter, 0, len(filters))
	for _, f := range filters {
		if f == nil || f.Id == "" {
			return nil, ErrEffectivePolicy
		}
		copy := proto.Clone(f).(*management.Filter)
		slices.Sort(copy.TargetHunters)
		copy.TargetHunters = slices.Compact(copy.TargetHunters)
		if previous, exists := seen[copy.Id]; exists {
			if !proto.Equal(previous, copy) {
				return nil, ErrEffectivePolicy
			}
			continue
		}
		seen[copy.Id] = copy
		result = append(result, copy)
	}
	return result, nil
}

// ProjectCapturePolicy returns one detached enabled, exactly targeted policy for
// matchers, capture restrictions and active counts. Disabled/other-source rules
// remain desired policy but cannot select observations or grant output authority.
func ProjectCapturePolicy(filters []*management.Filter, options CapturePolicyOptions) ([]*management.Filter, error) {
	desired, err := DeduplicateFilterDefinitions(filters)
	if err != nil {
		return nil, err
	}
	var effective []*management.Filter
	for _, f := range desired {
		if !f.Enabled {
			continue
		}
		if f.DistributionScope == management.FilterDistributionScope_FILTER_DISTRIBUTION_SCOPE_LOCAL_ONLY && !options.IncludeLocalOnly {
			continue
		}
		if len(f.TargetHunters) > 0 && (options.SourceID == "" || !slices.Contains(f.TargetHunters, options.SourceID)) {
			continue
		}
		if err := ValidateManagedFilter(f); err != nil {
			return nil, ErrEffectivePolicy
		}
		if options.Supports != nil && !options.Supports(f.Type) {
			return nil, ErrEffectivePolicy
		}
		if f.Type == management.FilterType_FILTER_IMSI || f.Type == management.FilterType_FILTER_IMEI {
			digits := 0
			for _, ch := range f.Pattern {
				if ch >= '0' && ch <= '9' {
					digits++
				}
			}
			if digits != 15 && !(f.Type == management.FilterType_FILTER_IMEI && digits == 14) {
				return nil, ErrEffectivePolicy
			}
		}
		if f.Type == management.FilterType_FILTER_IP_ADDRESS {
			// Capturing matchers support concrete addresses and CIDRs. Managed
			// storage also accepts wildcard text, which cannot be silently ignored
			// here or turn an active policy into an apparent empty allow policy.
			if prefix, err := netip.ParsePrefix(strings.TrimSpace(f.Pattern)); err == nil {
				if prefix.Addr().Zone() != "" {
					return nil, ErrEffectivePolicy
				}
				if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
					prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
				}
				f.Pattern = prefix.Masked().String()
			} else if address, err := netip.ParseAddr(strings.TrimSpace(f.Pattern)); err == nil && address.Zone() == "" {
				f.Pattern = address.Unmap().String()
			} else {
				return nil, ErrEffectivePolicy
			}
		}
		effective = append(effective, f)
	}
	return effective, nil
}

// SupportsCaptureFilterType describes selectors implemented by the capture
// application matcher, plus the BPF restriction implemented by capture itself.
// Consumers may further restrict this catalog to their installed protocol path.
func SupportsCaptureFilterType(kind management.FilterType) bool {
	switch kind {
	case management.FilterType_FILTER_BPF,
		management.FilterType_FILTER_SIP_USER, management.FilterType_FILTER_SIP_URI,
		management.FilterType_FILTER_PHONE_NUMBER, management.FilterType_FILTER_IP_ADDRESS,
		management.FilterType_FILTER_IMSI, management.FilterType_FILTER_IMEI,
		management.FilterType_FILTER_DNS_DOMAIN,
		management.FilterType_FILTER_EMAIL_ADDRESS, management.FilterType_FILTER_EMAIL_SUBJECT,
		management.FilterType_FILTER_TLS_SNI, management.FilterType_FILTER_TLS_JA3,
		management.FilterType_FILTER_TLS_JA3S, management.FilterType_FILTER_TLS_JA4,
		management.FilterType_FILTER_RADIUS_USERNAME, management.FilterType_FILTER_RADIUS_MAC,
		management.FilterType_FILTER_RADIUS_ATTRIBUTE, management.FilterType_FILTER_RADIUS_COMPOUND:
		return true
	default:
		return false
	}
}
