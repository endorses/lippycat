//go:build hunter || tap || all

package hunter

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/ahocorasick"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/endorses/lippycat/internal/pkg/hunter/filter"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/phonematcher"
	"github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/kentik/patricia"
	"github.com/kentik/patricia/generics_tree"
	"github.com/spf13/viper"
)

// NoFilterPolicy controls behavior when no filters are configured
type NoFilterPolicy string

const (
	// NoFilterPolicyAllow explicitly allows packets when no selectors are set.
	NoFilterPolicyAllow NoFilterPolicy = "allow"
	// NoFilterPolicyDeny blocks packets when no selectors are set (default).
	NoFilterPolicyDeny NoFilterPolicy = "deny"
)

// parsedFilter holds a parsed pattern with its type for matching
type parsedFilter struct {
	id          string                // Filter ID from management.Filter (for LI correlation)
	original    string                // Original pattern from user (for logging)
	pattern     string                // Parsed pattern (wildcards stripped)
	patternType filtering.PatternType // Type of matching (prefix, suffix, contains)
	gpuType     gpuaccel.PatternType  // GPU pattern type for SIMD matching
}

// ApplicationFilter handles GPU-accelerated application-layer packet filtering
// Supports multiple protocols via the detector and can be extended with protocol-specific filters
type ApplicationFilter struct {
	// Serializes policy mutation and admission publication while callbacks run
	// outside mu (and may safely query the authoritative application filter).
	admissionMu       sync.Mutex
	admissionObserver func([]netip.Prefix, bool) error
	admissionPreparer func([]netip.Prefix, bool) (filtering.PreparedApplicationPolicy, error)
	sourceID          string
	policyPublished   bool
	policyGeneration  uint64
	policyClosed      bool

	radiusFilters   []radiusApplicationFilter
	gpuAccel        *gpuaccel.GPUAccelerator
	ownsDetector    bool
	detector        *detector.Detector // Protocol detector for accurate protocol detection
	config          *gpuaccel.GPUConfig
	sipUsers        []parsedFilter    // Parsed SIP user patterns (user part only, suffix matching)
	sipURIs         []parsedFilter    // Parsed SIP URI patterns (user@domain, exact/contains matching)
	phoneNumbers    []parsedFilter    // Parsed phone number patterns
	ipAddresses     []string          // IP addresses as strings (for display/logging)
	imsiFilters     map[string]string // IMSI (15 digits) -> filter ID
	imeiFilters     map[string]string // IMEI (15 digits) -> filter ID
	patterns        []gpuaccel.GPUPattern
	acPatterns      []ahocorasick.Pattern        // AC patterns for GPU backend (SIP users only)
	acMatcher       *ahocorasick.BufferedMatcher // Aho-Corasick matcher for SIP user matching (alphanumeric)
	phoneACPatterns []ahocorasick.Pattern
	phoneACMatcher  *ahocorasick.BufferedMatcher
	phoneMatcher    *phonematcher.Matcher        // Bloom+hash matcher for phone numbers (LI-optimized)
	sipURIPatterns  []ahocorasick.Pattern        // AC patterns for SIPURI matching (user@domain)
	sipURIMatcher   *ahocorasick.BufferedMatcher // Separate Aho-Corasick matcher for SIPURI matching

	// Protocol-specific matchers
	dnsMatcher   *filter.DNSMatcher   // DNS domain pattern matcher
	emailMatcher *filter.EmailMatcher // Email address/subject pattern matcher
	tlsMatcher   *filter.TLSMatcher   // TLS SNI/JA3/JA3S/JA4 matcher
	tlsParser    *tls.Parser          // TLS handshake parser for metadata extraction

	// Filter ID mappings for LI correlation
	phoneACPatternToFilterID map[int]string
	acPatternToFilterID      map[int]string      // Raw SIP user AC pattern ID -> filter ID
	phoneNumberToFilterID    map[string][]string // Normalized phone number -> filter IDs (for PhoneNumberMatcher)
	sipURIPatternToFilterID  map[int]string      // SIPURI AC pattern ID -> filter ID

	// IP filter data structures for O(1) exact matching and O(prefix) CIDR matching
	exactIPv4      map[netip.Addr][]string       // Hash map for O(1) exact IPv4 lookup (value = filter IDs)
	exactIPv6      map[netip.Addr][]string       // Hash map for O(1) exact IPv6 lookup (value = filter IDs)
	cidrTreeV4     *generics_tree.TreeV4[string] // Radix tree for IPv4 CIDR matching (tag = filter ID)
	cidrTreeV6     *generics_tree.TreeV6[string] // Radix tree for IPv6 CIDR matching (tag = filter ID)
	hasCIDRFilters bool                          // Whether any CIDR filters are present

	mu                             sync.RWMutex
	enabled                        bool
	gpuPhoneACBuilt                bool
	gpuACBuilt                     bool // Whether GPU has the raw SIP user automaton built
	gpuSIPURIACBuilt               bool // Whether GPU has SIPURI AC automaton built
	selectionFingerprints          map[string][32]byte
	selectionDefinitions           map[string][32]byte
	mailSelectionRules             []mailSelectionRule
	httpSelectionRules             []httpSelectionRule
	httpSelectionEnabled           bool
	unfilteredSelectionFingerprint [32]byte
	noFilterPolicy                 NoFilterPolicy // Policy when no filters are configured (allow/deny)
}

// NewApplicationFilter creates a new application-layer filter with optional GPU acceleration
// This filter is protocol-agnostic and uses the detector to identify protocols
func NewApplicationFilter(config *gpuaccel.GPUConfig) (*ApplicationFilter, error) {
	limits, err := detector.ResolveLimits(viper.GetViper())
	if err != nil {
		return nil, err
	}
	return NewApplicationFilterWithLimits(config, limits)
}

// NewApplicationFilterWithLimits uses the caller's immutable bounded snapshot.
func NewApplicationFilterWithLimits(config *gpuaccel.GPUConfig, limits detector.Limits) (*ApplicationFilter, error) {
	protocolDetector, detectorErr := detector.InitDefaultWithConfig(limits)
	if detectorErr != nil {
		return nil, detectorErr
	}

	return newApplicationFilterWithDetector(config, protocolDetector, false)
}

// NewApplicationFilterWithObservationClock owns independent detection state.
// Its lifetime must span transport replacements and end after capture joins.
func NewApplicationFilterWithObservationClock(config *gpuaccel.GPUConfig, limits detector.Limits, clock *observationclock.Clock) (*ApplicationFilter, error) {
	protocolDetector, err := detector.NewWithDefaultSignaturesClock(limits, clock)
	if err != nil {
		return nil, err
	}
	return newApplicationFilterWithDetector(config, protocolDetector, true)
}

func newApplicationFilterWithDetector(config *gpuaccel.GPUConfig, protocolDetector *detector.Detector, owned bool) (*ApplicationFilter, error) {
	// Convert gpuaccel.PatternAlgorithm to ahocorasick.Algorithm
	acAlgorithm := ahocorasick.AlgorithmAuto
	if config != nil {
		switch config.PatternAlgorithm {
		case gpuaccel.PatternAlgorithmLinear:
			acAlgorithm = ahocorasick.AlgorithmLinear
		case gpuaccel.PatternAlgorithmAhoCorasick:
			acAlgorithm = ahocorasick.AlgorithmAhoCorasick
		case gpuaccel.PatternAlgorithmAuto:
			acAlgorithm = ahocorasick.AlgorithmAuto
		}
	}

	af := &ApplicationFilter{
		config:                   config,
		ownsDetector:             owned,
		detector:                 protocolDetector, // Use the validated shared detector.
		sipUsers:                 make([]parsedFilter, 0),
		sipURIs:                  make([]parsedFilter, 0),
		phoneNumbers:             make([]parsedFilter, 0),
		ipAddresses:              make([]string, 0),
		imsiFilters:              make(map[string]string),
		imeiFilters:              make(map[string]string),
		patterns:                 make([]gpuaccel.GPUPattern, 0),
		acPatterns:               make([]ahocorasick.Pattern, 0),
		acMatcher:                ahocorasick.NewBufferedMatcherWithAlgorithm(acAlgorithm), // Aho-Corasick for SIP users
		phoneACMatcher:           ahocorasick.NewBufferedMatcherWithAlgorithm(acAlgorithm),
		phoneMatcher:             phonematcher.New(), // Bloom+hash for phone numbers (LI-optimized)
		sipURIPatterns:           make([]ahocorasick.Pattern, 0),
		sipURIMatcher:            ahocorasick.NewBufferedMatcherWithAlgorithm(acAlgorithm), // Separate AC for SIPURI
		dnsMatcher:               filter.NewDNSMatcher(),                                   // DNS domain matcher
		emailMatcher:             filter.NewEmailMatcher(),                                 // Email address/subject matcher
		tlsMatcher:               filter.NewTLSMatcher(),                                   // TLS SNI/JA3/JA3S/JA4 matcher
		tlsParser:                tls.NewParser(),                                          // TLS handshake parser
		phoneACPatternToFilterID: make(map[int]string),
		acPatternToFilterID:      make(map[int]string),
		phoneNumberToFilterID:    make(map[string][]string),
		sipURIPatternToFilterID:  make(map[int]string),
		exactIPv4:                make(map[netip.Addr][]string),
		exactIPv6:                make(map[netip.Addr][]string),
		cidrTreeV4:               generics_tree.NewTreeV4[string](),
		cidrTreeV6:               generics_tree.NewTreeV6[string](),
		hasCIDRFilters:           false,
		enabled:                  config != nil && config.Enabled,
		gpuACBuilt:               false,
		noFilterPolicy:           NoFilterPolicyDeny,
	}

	// Initialize GPU accelerator if enabled
	if af.enabled {
		gpuAccel, err := gpuaccel.NewGPUAccelerator(config)
		if err != nil {
			logger.Warn("Failed to initialize GPU accelerator for application-layer filtering, falling back to CPU", "error", err)
			af.enabled = false
		} else {
			af.gpuAccel = gpuAccel
		}
	}

	logger.Info("Application filter initialized",
		"protocol_detector", "centralized",
		"pattern_algorithm", string(acAlgorithm),
		"gpu_enabled", af.enabled)
	return af, nil
}

// SetNoFilterPolicy sets the policy for when no filters are configured.
// NoFilterPolicyAllow explicitly allows packets when no selectors are set.
// NoFilterPolicyDeny (default) blocks packets when no selectors are set.
func (af *ApplicationFilter) SetNoFilterPolicy(policy NoFilterPolicy) {
	af.admissionMu.Lock()
	defer af.admissionMu.Unlock()
	af.mu.Lock()
	if af.admissionPreparer != nil {
		prefixes, _ := af.admissionSnapshotLocked()
		noFilters := af.policyPublished && len(af.selectionFingerprints) == 0 && policy == NoFilterPolicyAllow
		prepare := af.admissionPreparer
		af.mu.Unlock()
		participant, err := prepare(prefixes, noFilters)
		if err == nil && participant == nil {
			err = errors.New("application admission preparer returned no policy")
		}
		if err == nil {
			err = participant.Commit()
		}
		if err != nil {
			if participant != nil {
				err = errors.Join(err, participant.Close())
			}
			logger.Error("Reject no-filter policy update", "error", err)
			return
		}
		defer func() {
			if err := participant.Close(); err != nil {
				logger.Error("Close no-filter admission policy", "error", err)
			}
		}()
		af.mu.Lock()
	}
	defer af.publishAdmissionAndUnlock()

	af.noFilterPolicy = policy
	af.updateUnfilteredSelectionLocked()
	logger.Info("No-filter policy updated", "policy", string(policy))
}

// GetNoFilterPolicy returns the current no-filter policy.
func (af *ApplicationFilter) GetNoFilterPolicy() NoFilterPolicy {
	af.mu.RLock()
	defer af.mu.RUnlock()
	return af.noFilterPolicy
}

// NewVoIPFilter is a deprecated alias for NewApplicationFilter
// Maintained for backward compatibility
func NewVoIPFilter(config *gpuaccel.GPUConfig) (*ApplicationFilter, error) {
	logger.Warn("NewVoIPFilter is deprecated, use NewApplicationFilter instead")
	return NewApplicationFilter(config)
}

// filteringToGPUPatternType converts filtering.PatternType to gpuaccel.PatternType
func filteringToGPUPatternType(pt filtering.PatternType) gpuaccel.PatternType {
	switch pt {
	case filtering.PatternTypePrefix:
		return gpuaccel.PatternTypePrefix
	case filtering.PatternTypeSuffix:
		return gpuaccel.PatternTypeSuffix
	case filtering.PatternTypeContains:
		return gpuaccel.PatternTypeContains
	default:
		return gpuaccel.PatternTypeContains
	}
}

// SetSourceID binds target eligibility before the first policy is installed.
// A producer cannot reinterpret retained selection by changing its identity.
func (af *ApplicationFilter) SetSourceID(sourceID string) error {
	af.admissionMu.Lock()
	defer af.admissionMu.Unlock()
	if strings.TrimSpace(sourceID) == "" {
		return errors.New("application filter source identity is required")
	}
	if af.policyPublished && af.sourceID != sourceID {
		return errors.New("application filter source identity is already bound")
	}
	af.sourceID = sourceID
	af.policyGeneration++
	return nil
}

// SupportsFilterType reports the families this matcher can compile. BPF is
// accepted as capture-only policy and never supplies an application identity.
func (af *ApplicationFilter) SupportsFilterType(kind management.FilterType) bool {
	af.mu.RLock()
	defer af.mu.RUnlock()
	return af.supportsFilterTypeLocked(kind)
}

// UpdateFilters preserves the last valid policy when a legacy void caller
// submits an invalid candidate. Policy coordinators should use the checked API.
func (af *ApplicationFilter) UpdateFilters(filters []*management.Filter) {
	if err := af.UpdateFiltersChecked(filters); err != nil {
		logger.Error("Rejected application filter policy", "error", err)
	}
}

// UpdateFiltersChecked validates one detached effective policy before any
// matcher, proof lifetime or admission observer can see a candidate mutation.
func (af *ApplicationFilter) UpdateFiltersChecked(filters []*management.Filter) error {
	return af.UpdateFiltersStateChecked(filters, true)
}

// IsPolicyInitialized reports whether an authoritative policy has been published.
func (af *ApplicationFilter) IsPolicyInitialized() bool {
	af.mu.RLock()
	defer af.mu.RUnlock()
	return af.policyPublished
}

// ValidateFiltersChecked prepares a detached candidate without publishing policy,
// admission state, or proof lifetimes. Coordinators use it before first capture
// installation while the application policy must remain absent.
func (af *ApplicationFilter) ValidateFiltersChecked(filters []*management.Filter) error {
	af.admissionMu.Lock()
	defer af.admissionMu.Unlock()
	_, _, _, _, err := af.prepareFiltersLocked(filters)
	return err
}

func (af *ApplicationFilter) prepareFiltersLocked(filters []*management.Filter) ([]*management.Filter, *ahocorasick.BufferedMatcher, *ahocorasick.BufferedMatcher, *ahocorasick.BufferedMatcher, error) {
	effective, err := filtering.ProjectCapturePolicy(filters, filtering.CapturePolicyOptions{SourceID: af.sourceID, IncludeLocalOnly: true, Supports: af.SupportsFilterType})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	for _, filter := range effective {
		if filter.Type == management.FilterType_FILTER_PHONE_NUMBER {
			canonical, err := filtering.CanonicalizePhonePattern(filter.Pattern)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			filter.Pattern = canonical
		}
	}
	if err := validateHTTPSelectionFilters(effective); err != nil {
		return nil, nil, nil, nil, err
	}
	acMatcher, phoneACMatcher, sipURIMatcher, err := prepareApplicationSIPMatchers(effective, af.acMatcher.GetAlgorithm(), af.sipURIMatcher.GetAlgorithm())
	return effective, acMatcher, phoneACMatcher, sipURIMatcher, err
}

// UpdateFiltersStateChecked atomically restores both policy and its initialization
// state. An absent policy cannot carry selectors or grant unfiltered authority.
func (af *ApplicationFilter) UpdateFiltersStateChecked(filters []*management.Filter, initialized bool) error {
	return af.updateFiltersStateDetached(filters, initialized)
}

// updateFiltersStateDetached also supplies the compatibility updater, whose
// legacy admission observer records desired state for retry on callback failure.
func (af *ApplicationFilter) updateFiltersStateDetached(filters []*management.Filter, initialized bool) error {
	if !initialized && len(filters) != 0 {
		return fmt.Errorf("absent application policy cannot contain filters")
	}
	af.admissionMu.Lock()
	if af.admissionPreparer != nil {
		af.admissionMu.Unlock()
		prepared, err := af.PrepareFiltersStateChecked(filters, initialized)
		if err != nil {
			return err
		}
		return errors.Join(prepared.Commit(), prepared.Close())
	}
	defer af.admissionMu.Unlock()
	if af.policyClosed {
		return errors.New("application filter is closed")
	}
	// Build CPU matchers before publishing positional IDs or proof lifetimes.
	// A previous automaton must never match under the replacement ID map.
	filters, acMatcher, phoneACMatcher, sipURIMatcher, err := af.prepareFiltersLocked(filters)
	if err != nil {
		return err
	}
	af.mu.Lock()
	defer af.publishAdmissionAndUnlock()
	af.policyPublished = initialized

	af.updateSelectionFingerprintsLocked(filters)
	af.updateMailSelectionRulesLocked(filters)
	af.updateHTTPSelectionRulesLocked(filters)
	af.updateRADIUSFiltersLocked(filters)

	// Clear existing
	af.sipUsers = af.sipUsers[:0]
	af.sipURIs = af.sipURIs[:0]
	af.phoneNumbers = af.phoneNumbers[:0]
	af.ipAddresses = af.ipAddresses[:0]
	af.patterns = af.patterns[:0]
	af.acPatterns = af.acPatterns[:0]
	af.phoneACPatterns = af.phoneACPatterns[:0]
	af.gpuPhoneACBuilt = false
	af.sipURIPatterns = af.sipURIPatterns[:0]
	af.gpuACBuilt = false
	af.gpuSIPURIACBuilt = false

	// Reset IP filter data structures
	af.exactIPv4 = make(map[netip.Addr][]string)
	af.exactIPv6 = make(map[netip.Addr][]string)
	af.cidrTreeV4 = generics_tree.NewTreeV4[string]()
	af.cidrTreeV6 = generics_tree.NewTreeV6[string]()
	af.hasCIDRFilters = false

	// Reset filter ID mappings
	af.acPatternToFilterID = make(map[int]string)
	af.phoneACPatternToFilterID = make(map[int]string)
	af.phoneNumberToFilterID = make(map[string][]string)
	af.sipURIPatternToFilterID = make(map[int]string)
	af.imsiFilters = make(map[string]string)
	af.imeiFilters = make(map[string]string)

	// Build new filter lists
	// Note: BPF filters are NOT handled here - they require capture restart
	// and are managed by filtering.Manager
	for _, filter := range filters {
		switch filter.Type {
		case management.FilterType_FILTER_SIP_USER:
			// Parse pattern for wildcard support (e.g., "alice*", "*456789")
			pattern, patternType := filtering.ParsePattern(filter.Pattern)
			gpuType := filteringToGPUPatternType(patternType)

			af.sipUsers = append(af.sipUsers, parsedFilter{
				id:          filter.Id,
				original:    filter.Pattern,
				pattern:     pattern,
				patternType: patternType,
				gpuType:     gpuType,
			})

			// Create GPU pattern for SIP user matching
			af.patterns = append(af.patterns, gpuaccel.GPUPattern{
				ID:            len(af.patterns),
				Pattern:       []byte(pattern),
				PatternLen:    len(pattern),
				Type:          gpuType,
				CaseSensitive: false,
			})

		case management.FilterType_FILTER_PHONE_NUMBER:
			// Parse pattern for wildcard support (e.g., "*456789" for suffix match)
			pattern, patternType := filtering.ParsePattern(filter.Pattern)
			gpuType := filteringToGPUPatternType(patternType)

			af.phoneNumbers = append(af.phoneNumbers, parsedFilter{
				id:          filter.Id,
				original:    filter.Pattern,
				pattern:     pattern,
				patternType: patternType,
				gpuType:     gpuType,
			})

			// Create GPU pattern for phone number matching
			af.patterns = append(af.patterns, gpuaccel.GPUPattern{
				ID:            len(af.patterns),
				Pattern:       []byte(pattern),
				PatternLen:    len(pattern),
				Type:          gpuType,
				CaseSensitive: false,
			})

		case management.FilterType_FILTER_IP_ADDRESS:
			af.ipAddresses = append(af.ipAddresses, filter.Pattern)
			// Parse IP address or CIDR range
			// IP addresses are matched at network layer (headers), not payload
			// GPU acceleration doesn't apply here

			// First try parsing as CIDR (e.g., "10.0.0.0/8", "2001:db8::/32")
			if prefix, err := netip.ParsePrefix(filter.Pattern); err == nil {
				// CIDR filter - add to radix tree for O(prefix) lookup
				if prefix.Addr().Is4() {
					ipv4Addr, _, _ := patricia.ParseFromNetIPPrefix(prefix)
					if ipv4Addr != nil {
						af.cidrTreeV4.Add(*ipv4Addr, filter.Id, nil)
						af.hasCIDRFilters = true
					}
				} else {
					_, ipv6Addr, _ := patricia.ParseFromNetIPPrefix(prefix)
					if ipv6Addr != nil {
						af.cidrTreeV6.Add(*ipv6Addr, filter.Id, nil)
						af.hasCIDRFilters = true
					}
				}
			} else if addr, err := netip.ParseAddr(filter.Pattern); err == nil {
				// Exact IP address - add to hash map for O(1) lookup
				if addr.Is4() {
					af.exactIPv4[addr] = append(af.exactIPv4[addr], filter.Id)
				} else {
					af.exactIPv6[addr] = append(af.exactIPv6[addr], filter.Id)
				}
			} else {
				// Legacy fallback: try net.ParseIP for non-standard formats
				if ip := net.ParseIP(filter.Pattern); ip != nil {
					if addr, ok := netip.AddrFromSlice(ip); ok {
						if addr.Is4() {
							af.exactIPv4[addr.Unmap()] = append(af.exactIPv4[addr.Unmap()], filter.Id)
						} else {
							af.exactIPv6[addr] = append(af.exactIPv6[addr], filter.Id)
						}
					}
				} else {
					logger.Warn("Failed to parse IP address filter")
				}
			}

		case management.FilterType_FILTER_SIP_URI:
			// SIPURI filter: extracts user@domain for exact/pattern matching
			// Different from SIPUser which only extracts user part for suffix matching
			pattern, patternType := filtering.ParsePattern(filter.Pattern)
			gpuType := filteringToGPUPatternType(patternType)

			af.sipURIs = append(af.sipURIs, parsedFilter{
				id:          filter.Id,
				original:    filter.Pattern,
				pattern:     pattern,
				patternType: patternType,
				gpuType:     gpuType,
			})

			// DNS domain filters are handled by the dedicated DNS matcher
			// case management.FilterType_FILTER_DNS_DOMAIN: handled below

			// Future: Add other protocol-specific filters here
			// case management.FilterType_FILTER_HTTP_HOST:
			// case management.FilterType_FILTER_HTTP_URL:

		case management.FilterType_FILTER_IMSI:
			// IMSI filter: 15 digits from Authorization or P-Asserted-Identity
			// Normalize to remove non-digits and validate length
			normalized := normalizeIdentifier(filter.Pattern, 15)
			if normalized != "" {
				af.imsiFilters[normalized] = filter.Id
			} else {
				logger.Warn("Invalid IMSI filter pattern (expected 15 digits)")
			}

		case management.FilterType_FILTER_IMEI:
			// IMEI filter: 14-15 digits from Contact +sip.instance
			// Normalize to remove non-digits and validate length
			normalized := normalizeIdentifier(filter.Pattern, 15)
			if normalized == "" {
				// Try 14 digits (without check digit)
				normalized = normalizeIdentifier(filter.Pattern, 14)
				if normalized != "" {
					normalized = normalized + "0" // Pad to 15 with placeholder check digit
				}
			}
			if normalized != "" {
				af.imeiFilters[normalized] = filter.Id
			} else {
				logger.Warn("Invalid IMEI filter pattern (expected 14-15 digits)")
			}
		}
	}

	// Update DNS matcher with all filters (it extracts DNS domain filters internally)
	if af.dnsMatcher != nil {
		af.dnsMatcher.UpdateFilters(filters)
	}

	// Update email matcher with all filters (it extracts email address/subject filters internally)
	if af.emailMatcher != nil {
		af.emailMatcher.UpdateFilters(filters)
	}

	// Update TLS matcher with all filters (it extracts TLS SNI/JA3/JA3S/JA4 filters internally)
	if af.tlsMatcher != nil {
		af.tlsMatcher.UpdateFilters(filters)
	}

	logger.Info("Updated application-level filters (hot-reload, no restart)",
		"sip_users", len(af.sipUsers),
		"sip_uris", len(af.sipURIs),
		"phone_numbers", len(af.phoneNumbers),
		"ip_addresses", len(af.ipAddresses),
		"imsi_filters", len(af.imsiFilters),
		"imei_filters", len(af.imeiFilters),
		"dns_domains", af.dnsMatcher.HasFilters(),
		"email_filters", af.emailMatcher.HasFilters(),
		"tls_filters", af.tlsMatcher.HasFilters(),
		"gpu_enabled", af.enabled)

	// Keep raw SIP users and normalized wildcard phones in independent AC
	// automatons. Plain digit phone selectors retain the optimized suffix map.
	af.acPatterns = make([]ahocorasick.Pattern, 0, len(af.sipUsers))
	af.phoneACPatterns = make([]ahocorasick.Pattern, 0, len(af.phoneNumbers))
	exactPhonePatterns := make([]string, 0, len(af.phoneNumbers))

	// Add SIP user patterns to AC
	for i, f := range af.sipUsers {
		patternID := i
		af.acPatterns = append(af.acPatterns, ahocorasick.Pattern{
			ID:   patternID,
			Text: f.pattern,
			Type: f.patternType,
		})
		// Map AC pattern ID to filter ID for LI correlation
		af.acPatternToFilterID[patternID] = f.id
	}

	// Explicit wildcards use the numeric phone automaton; plain digits use
	// the existing Bloom/hash suffix matcher.
	for i, f := range af.phoneNumbers {
		if strings.Contains(f.original, "*") || f.patternType != filtering.PatternTypeContains || !phonematcher.IsDigitsOnly(f.pattern) {
			// Wildcard pattern OR non-digit pattern - use AC for substring/wildcard matching
			patternID := i
			af.phoneACPatterns = append(af.phoneACPatterns, ahocorasick.Pattern{
				ID:   patternID,
				Text: f.pattern,
				Type: f.patternType,
			})
			// Map AC pattern ID to filter ID for LI correlation
			af.phoneACPatternToFilterID[patternID] = f.id
		} else {
			// Pure digit pattern (LI use case) - use PhoneNumberMatcher
			exactPhonePatterns = append(exactPhonePatterns, f.pattern)
			// Map normalized phone number to filter ID for LI correlation
			af.phoneNumberToFilterID[f.pattern] = append(af.phoneNumberToFilterID[f.pattern], f.id)
		}
	}

	// Publish the already-built matcher with its positional ID map.
	af.acMatcher = acMatcher
	af.phoneACMatcher = phoneACMatcher

	// Update PhoneNumberMatcher with exact phone number patterns
	// Uses bloom filter + hash set for O(1) suffix matching (LI-optimized)
	af.phoneMatcher.UpdatePatterns(exactPhonePatterns)

	// Build SIPURI AC patterns (separate automaton for user@domain matching)
	af.sipURIPatterns = make([]ahocorasick.Pattern, 0, len(af.sipURIs))
	for i, f := range af.sipURIs {
		patternID := i
		af.sipURIPatterns = append(af.sipURIPatterns, ahocorasick.Pattern{
			ID:   patternID,
			Text: f.pattern,
			Type: f.patternType,
		})
		// Map SIPURI AC pattern ID to filter ID for LI correlation
		af.sipURIPatternToFilterID[patternID] = f.id
	}

	// Publish the already-built SIPURI matcher with its positional ID map.
	af.sipURIMatcher = sipURIMatcher

	// GPU matching uses distinct named automatons for raw users, numeric
	// wildcard phones and SIP URIs. Plain phones retain CPU Bloom/hash matching.
	if af.enabled && af.gpuAccel != nil {
		backend := af.gpuAccel.Backend()
		if backend != nil {
			// Build default automaton for SIPUser patterns only
			if len(af.acPatterns) > 0 {
				if err := backend.BuildNamedAutomaton("default", af.acPatterns); err != nil {
					logger.Warn("Failed to build GPU AC automaton for SIPUser, will use CPU fallback",
						"error", err,
						"pattern_count", len(af.acPatterns))
				} else {
					af.gpuACBuilt = true
					logger.Debug("GPU AC automaton built successfully for SIPUser",
						"pattern_count", len(af.acPatterns))
				}
			}

			if len(af.phoneACPatterns) > 0 {
				if err := backend.BuildNamedAutomaton("phone", af.phoneACPatterns); err != nil {
					logger.Warn("Failed to build GPU phone automaton, using CPU fallback", "error", err)
				} else {
					af.gpuPhoneACBuilt = true
				}
			}
			// Build separate automaton for SIPURI patterns
			if len(af.sipURIPatterns) > 0 {
				if err := backend.BuildNamedAutomaton("sipuri", af.sipURIPatterns); err != nil {
					logger.Warn("Failed to build GPU AC automaton for SIPURI, will use CPU fallback",
						"error", err,
						"pattern_count", len(af.sipURIPatterns))
				} else {
					af.gpuSIPURIACBuilt = true
					logger.Debug("GPU AC automaton built successfully for SIPURI",
						"pattern_count", len(af.sipURIPatterns))
				}
			}
		}
	}
	return nil
}

// prepareApplicationSIPMatchers builds independent family matchers with their
// own positional IDs before any policy or attribution state is published.
func prepareApplicationSIPMatchers(filters []*management.Filter, algorithm, uriAlgorithm ahocorasick.Algorithm) (*ahocorasick.BufferedMatcher, *ahocorasick.BufferedMatcher, *ahocorasick.BufferedMatcher, error) {
	var users, phones, uris []ahocorasick.Pattern
	phoneIndex := 0
	for _, filter := range filters {
		pattern, kind := filtering.ParsePattern(filter.Pattern)
		switch filter.Type {
		case management.FilterType_FILTER_SIP_USER:
			users = append(users, ahocorasick.Pattern{ID: len(users), Text: pattern, Type: kind})
		case management.FilterType_FILTER_PHONE_NUMBER:
			if strings.Contains(filter.Pattern, "*") {
				phones = append(phones, ahocorasick.Pattern{ID: phoneIndex, Text: pattern, Type: kind})
			}
			phoneIndex++
		case management.FilterType_FILTER_SIP_URI:
			uris = append(uris, ahocorasick.Pattern{ID: len(uris), Text: pattern, Type: kind})
		}
	}
	matcher := ahocorasick.NewBufferedMatcherWithAlgorithm(algorithm)
	if err := matcher.UpdatePatternsSync(users); err != nil {
		return nil, nil, nil, fmt.Errorf("prepare SIP identity matcher: %w", err)
	}
	phoneMatcher := ahocorasick.NewBufferedMatcherWithAlgorithm(algorithm)
	if err := phoneMatcher.UpdatePatternsSync(phones); err != nil {
		return nil, nil, nil, fmt.Errorf("prepare phone wildcard matcher: %w", err)
	}
	uriMatcher := ahocorasick.NewBufferedMatcherWithAlgorithm(uriAlgorithm)
	if err := uriMatcher.UpdatePatternsSync(uris); err != nil {
		return nil, nil, nil, fmt.Errorf("prepare SIP URI matcher: %w", err)
	}
	return matcher, phoneMatcher, uriMatcher, nil
}

type packetMatchScope uint8

const (
	packetMatchFull packetMatchScope = iota
	// packetMatchMedia contains only filter families explicitly safe for RTP/RTCP.
	// Future media-applicable filter types must opt in to this scope.
	packetMatchMedia
)

// MatchPacket checks if a packet matches any of the filters.
func (af *ApplicationFilter) MatchPacket(packet gopacket.Packet) bool {
	matched, _ := af.matchPacket(packet, packetMatchFull, false)
	return matched
}

func (af *ApplicationFilter) matchPacket(packet gopacket.Packet, scope packetMatchScope, collectIDs bool) (bool, []string) {
	if packet != nil && packet.Metadata() != nil {
		af.AdvanceObservation(packet.Metadata().Timestamp)
	}
	af.mu.RLock()
	defer af.mu.RUnlock()
	return af.matchPacketLocked(packet, scope, collectIDs)
}

func (af *ApplicationFilter) matchPacketLocked(packet gopacket.Packet, scope packetMatchScope, collectIDs bool) (bool, []string) {
	hasDNSFilters := af.dnsMatcher != nil && af.dnsMatcher.HasFilters()
	hasEmailFilters := af.emailMatcher != nil && af.emailMatcher.HasFilters()
	hasTLSFilters := af.tlsMatcher != nil && af.tlsMatcher.HasFilters()
	hasVoIPFilters := len(af.sipUsers) > 0 || len(af.sipURIs) > 0 || len(af.phoneNumbers) > 0
	hasIMSIFilters := len(af.imsiFilters) > 0
	hasIMEIFilters := len(af.imeiFilters) > 0
	hasIPFilters := len(af.ipAddresses) > 0

	// Only a published empty selecting policy can use the configured fallback.
	if !af.hasSelectingPolicyLocked() {
		return af.allowsUnfilteredLocked(), nil
	}

	var matchedFilterIDs []string
	if hasIPFilters {
		if collectIDs {
			matchedFilterIDs = append(matchedFilterIDs, af.matchIPAddress(packet)...)
		} else if af.matchIPAddressBool(packet) {
			return true, nil
		}
	}
	if scope == packetMatchMedia || packetview.StatusOf(packet) != packetview.Terminal {
		return len(matchedFilterIDs) > 0, matchedFilterIDs
	}

	if hasDNSFilters {
		if matched, ids := af.matchDNSPacket(packet); matched {
			if !collectIDs {
				return true, nil
			}
			matchedFilterIDs = append(matchedFilterIDs, ids...)
		}
	}

	// Check email packets
	if hasEmailFilters {
		if matched, ids := af.matchEmailPacket(packet); matched {
			if !collectIDs {
				return true, nil
			}
			matchedFilterIDs = append(matchedFilterIDs, ids...)
		}
	}

	// Check TLS packets
	if hasTLSFilters {
		if matched, ids := af.matchTLSPacket(packet); matched {
			if !collectIDs {
				return true, nil
			}
			matchedFilterIDs = append(matchedFilterIDs, ids...)
		}
	}

	// Check VoIP packets (including IMSI/IMEI which are in SIP headers)
	if hasVoIPFilters || hasIMSIFilters || hasIMEIFilters {
		if af.isSIPPacket(packet) {
			// Get payload - use LayerContents() to get full message including headers
			// Payload() only returns the body (e.g., SDP for SIP), missing critical info
			appLayer := packet.ApplicationLayer()
			if appLayer != nil {
				payload := appLayer.LayerContents()
				sipHeaders := extractSIPHeaders(payload)

				// Check IMSI/IMEI first (separate from other VoIP filters)
				if hasIMSIFilters || hasIMEIFilters {
					if collectIDs {
						matchedFilterIDs = append(matchedFilterIDs, af.matchIMSIIMEIHeadersWithIDs(sipHeaders)...)
					} else if af.matchIMSIIMEIHeaders(sipHeaders) {
						return true, nil
					}
				}

				// Check other VoIP filters
				if hasVoIPFilters {
					// Use GPU if enabled and at least one GPU automaton is built
					if collectIDs {
						matchedFilterIDs = append(matchedFilterIDs, af.matchSIPHeadersWithCPUAndReturnIDs(sipHeaders)...)
					} else if af.enabled && af.gpuAccel != nil && (af.gpuACBuilt || af.gpuPhoneACBuilt || af.gpuSIPURIACBuilt) {
						return af.matchSIPHeadersWithGPU(sipHeaders), nil
					} else {
						return af.matchSIPHeadersWithCPU(sipHeaders), nil
					}
				}
			}
		}
	}

	return len(matchedFilterIDs) > 0, matchedFilterIDs
}

// MatchPacketWithIDs checks if a packet matches any filters and returns the matched filter IDs.
// This method is used for LI correlation - it returns which specific filters matched
// so the LI Manager can look up the corresponding intercept task XIDs.
func (af *ApplicationFilter) MatchPacketWithIDs(packet gopacket.Packet) (bool, []string) {
	return af.matchPacket(packet, packetMatchFull, true)
}

// MatchPacketLevelWithIDs evaluates only packet-level filters safe for
// classified media. Currently that is IP filtering plus the global no-filter
// policy; application payload and identity matchers are excluded.
func (af *ApplicationFilter) MatchPacketLevelWithIDs(packet gopacket.Packet) (bool, []string) {
	return af.matchPacket(packet, packetMatchMedia, true)
}

// matchWithCPUAndReturnIDs uses CPU matching and returns matched filter IDs.
// This is used by MatchPacketWithIDs for LI correlation.
func (af *ApplicationFilter) matchWithCPUAndReturnIDs(payload []byte) []string {
	return af.matchSIPHeadersWithCPUAndReturnIDs(extractSIPHeaders(payload))
}

func (af *ApplicationFilter) matchSIPHeadersWithCPUAndReturnIDs(sipHeaders sipHeaders) []string {
	var matchedFilterIDs []string
	seen := make(map[string]bool) // Deduplicate filter IDs

	// Extract usernames for SIPUser and PhoneNumber matching.
	// Cover all identity-bearing headers (From/To/P-Asserted-Identity/
	// P-Preferred-Identity/P-Called-Party-ID/Request-URI) so the target matches
	// whether it is the originator or the recipient of this message.
	var usernames []string
	if len(af.sipUsers) > 0 || len(af.phoneNumbers) > 0 {
		usernames = make([]string, 0, 6)
		for _, v := range sipHeaders.identityValues() {
			if user := voip.ExtractUserFromHeaderBytes(v); user != "" {
				usernames = append(usernames, user)
			}
		}
	}

	// Raw SIP user matching retains its own text and attribution lane.
	if len(af.acPatterns) > 0 && len(usernames) > 0 {
		for _, username := range usernames {
			results := af.acMatcher.Match([]byte(username))
			for _, result := range results {
				if filterID, ok := af.acPatternToFilterID[result.PatternID]; ok && filterID != "" {
					if !seen[filterID] {
						seen[filterID] = true
						matchedFilterIDs = append(matchedFilterIDs, filterID)
					}
				}
			}
		}
	}

	if len(af.phoneACPatterns) > 0 {
		for _, username := range usernames {
			digits := filtering.NormalizeObservedPhone(username)
			if digits == "" {
				continue
			}
			for _, result := range af.phoneACMatcher.Match([]byte(digits)) {
				if id := af.phoneACPatternToFilterID[result.PatternID]; id != "" && !seen[id] {
					seen[id] = true
					matchedFilterIDs = append(matchedFilterIDs, id)
				}
			}
		}
	}
	// Exact PhoneNumber matching: use PhoneNumberMatcher
	if af.phoneMatcher.Size() > 0 && len(usernames) > 0 {
		for _, username := range usernames {
			for _, matchedPhone := range af.phoneMatcher.MatchAll(filtering.NormalizeObservedPhone(username)) {
				for _, filterID := range af.phoneNumberToFilterID[matchedPhone] {
					if filterID != "" && !seen[filterID] {
						seen[filterID] = true
						matchedFilterIDs = append(matchedFilterIDs, filterID)
					}
				}
			}
		}
	}

	// SIPURI matching: extract user@domain, use exact/contains matching
	if len(af.sipURIs) > 0 {
		sipURIValues := make([]string, 0, 6)
		for _, v := range sipHeaders.identityValues() {
			if uri := voip.ExtractURIFromHeaderBytes(v); uri != "" {
				sipURIValues = append(sipURIValues, uri)
			}
		}

		for _, uri := range sipURIValues {
			results := af.sipURIMatcher.Match([]byte(uri))
			for _, result := range results {
				if filterID, ok := af.sipURIPatternToFilterID[result.PatternID]; ok && filterID != "" {
					if !seen[filterID] {
						seen[filterID] = true
						matchedFilterIDs = append(matchedFilterIDs, filterID)
					}
				}
			}
		}
	}

	return matchedFilterIDs
}

// MatchBatch checks multiple packets using GPU acceleration
// Uses Aho-Corasick automaton for O(n) username matching
func (af *ApplicationFilter) MatchBatch(packets []gopacket.Packet) []bool {
	af.mu.RLock()
	defer af.mu.RUnlock()

	results := make([]bool, len(packets))

	if !af.hasSelectingPolicyLocked() {
		for i := range results {
			results[i] = af.allowsUnfilteredLocked()
		}
		return results
	}
	hasVoIPFilters := len(af.sipUsers) > 0 || len(af.sipURIs) > 0 || len(af.phoneNumbers) > 0
	hasOtherFilters := len(af.radiusFilters) > 0 || len(af.ipAddresses) > 0 || (af.dnsMatcher != nil && af.dnsMatcher.HasFilters()) || (af.emailMatcher != nil && af.emailMatcher.HasFilters()) || (af.tlsMatcher != nil && af.tlsMatcher.HasFilters()) || len(af.imsiFilters) > 0 || len(af.imeiFilters) > 0 || !hasVoIPFilters
	// Completed-message selectors cannot be approximated by the SIP batch path.
	hasOtherFilters = hasOtherFilters || len(af.httpSelectionRules) > 0 || len(af.mailSelectionRules) > 0
	// The optimized batch path below is specific to SIP identity filters. Mixed
	// filter families require the complete per-packet semantics.
	if hasOtherFilters {
		for i, packet := range packets {
			results[i], _ = af.matchPacketLocked(packet, packetMatchFull, false)
		}
		return results
	}

	// Extract VoIP packets and payloads
	voipPayloads := make([][]byte, 0, len(packets))
	voipIndices := make([]int, 0, len(packets))

	for i, packet := range packets {
		if af.isSIPPacket(packet) {
			if appLayer := packet.ApplicationLayer(); appLayer != nil {
				// Use LayerContents() to get full message with headers
				payload := appLayer.LayerContents()
				voipPayloads = append(voipPayloads, payload)
				voipIndices = append(voipIndices, i)
			}
		}
	}

	// Use GPU batch processing if enabled and at least one GPU automaton is built
	if af.enabled && af.gpuAccel != nil && len(voipPayloads) > 1 && (af.gpuACBuilt || af.gpuPhoneACBuilt || af.gpuSIPURIACBuilt) {
		backend := af.gpuAccel.Backend()
		if backend != nil {
			voipHeaders := make([]sipHeaders, len(voipPayloads))
			for i, payload := range voipPayloads {
				voipHeaders[i] = extractSIPHeaders(payload)
			}
			matchedPayloads := make(map[int]bool)

			// Raw SIP user batch matching via GPU
			if af.gpuACBuilt && (len(af.sipUsers) > 0 || len(af.phoneNumbers) > 0) {
				allUsernames := make([][]byte, 0, len(voipPayloads)*3)
				usernameToPacket := make([]int, 0, len(voipPayloads)*3)

				for payloadIdx, sipHeaders := range voipHeaders {
					for _, v := range sipHeaders.identityValues() {
						if user := voip.ExtractUserFromHeaderBytes(v); user != "" {
							allUsernames = append(allUsernames, []byte(user))
							usernameToPacket = append(usernameToPacket, payloadIdx)
						}
					}
				}

				if len(allUsernames) > 0 {
					gpuResults, err := backend.MatchWithAutomaton("default", allUsernames)
					if err == nil {
						for usernameIdx, patternIDs := range gpuResults {
							if len(patternIDs) > 0 && usernameIdx < len(usernameToPacket) {
								matchedPayloads[usernameToPacket[usernameIdx]] = true
							}
						}
					}
				}
			}

			if af.gpuPhoneACBuilt {
				numbers := make([][]byte, 0, len(voipHeaders)*3)
				numberToPacket := make([]int, 0, len(voipHeaders)*3)
				for payloadIdx, headers := range voipHeaders {
					if matchedPayloads[payloadIdx] {
						continue
					}
					for _, value := range headers.identityValues() {
						if number := filtering.NormalizeObservedPhone(voip.ExtractUserFromHeaderBytes(value)); number != "" {
							numbers = append(numbers, []byte(number))
							numberToPacket = append(numberToPacket, payloadIdx)
						}
					}
				}
				if len(numbers) > 0 {
					gpuResults, err := backend.MatchWithAutomaton("phone", numbers)
					if err == nil {
						for i, ids := range gpuResults {
							if len(ids) > 0 && i < len(numberToPacket) {
								matchedPayloads[numberToPacket[i]] = true
							}
						}
					}
				}
			}

			// SIPURI batch matching via GPU
			if af.gpuSIPURIACBuilt && len(af.sipURIs) > 0 {
				allURIs := make([][]byte, 0, len(voipPayloads)*3)
				uriToPacket := make([]int, 0, len(voipPayloads)*3)

				for payloadIdx, sipHeaders := range voipHeaders {
					// Skip already matched packets
					if matchedPayloads[payloadIdx] {
						continue
					}
					for _, v := range sipHeaders.identityValues() {
						if uri := voip.ExtractURIFromHeaderBytes(v); uri != "" {
							allURIs = append(allURIs, []byte(uri))
							uriToPacket = append(uriToPacket, payloadIdx)
						}
					}
				}

				if len(allURIs) > 0 {
					gpuResults, err := backend.MatchWithAutomaton("sipuri", allURIs)
					if err == nil {
						for uriIdx, patternIDs := range gpuResults {
							if len(patternIDs) > 0 && uriIdx < len(uriToPacket) {
								matchedPayloads[uriToPacket[uriIdx]] = true
							}
						}
					}
				}
			}

			// Map results back to packet indices
			for payloadIdx, packetIdx := range voipIndices {
				results[packetIdx] = matchedPayloads[payloadIdx]
				if !results[packetIdx] {
					results[packetIdx] = af.matchSIPHeadersWithCPU(voipHeaders[payloadIdx])
				}
			}
			return results
		}
	}

	// CPU fallback
	for _, packetIdx := range voipIndices {
		results[packetIdx], _ = af.matchPacketLocked(packets[packetIdx], packetMatchFull, false)
	}

	return results
}

// matchWithGPU uses GPU acceleration for SIP user matching and CPU for phone numbers
// SIP users use GPU Aho-Corasick, phone numbers use CPU PhoneNumberMatcher (bloom+hash)
// SIPURI patterns use a separate GPU Aho-Corasick automaton
func (af *ApplicationFilter) matchWithGPU(payload []byte) bool {
	return af.matchSIPHeadersWithGPU(extractSIPHeaders(payload))
}

func (af *ApplicationFilter) matchSIPHeadersWithGPU(sipHeaders sipHeaders) bool {
	backend := af.gpuAccel.Backend()
	if backend == nil {
		return af.matchSIPHeadersWithCPU(sipHeaders)
	}

	// Extract usernames once for both SIPUser and PhoneNumber matching.
	// Cover all identity-bearing headers (From/To/P-Asserted-Identity/
	// P-Preferred-Identity/P-Called-Party-ID/Request-URI) so the target matches
	// whether it is the originator or the recipient of this message.
	var usernameStrs []string
	if len(af.sipUsers) > 0 || len(af.phoneNumbers) > 0 {
		usernameStrs = make([]string, 0, 6)
		for _, v := range sipHeaders.identityValues() {
			if user := voip.ExtractUserFromHeaderBytes(v); user != "" {
				usernameStrs = append(usernameStrs, user)
			}
		}
	}

	// Raw SIP user matching via its GPU automaton.
	if len(af.acPatterns) > 0 && len(usernameStrs) > 0 {
		if af.gpuACBuilt {
			usernames := make([][]byte, len(usernameStrs))
			for i, u := range usernameStrs {
				usernames[i] = []byte(u)
			}
			results, err := backend.MatchWithAutomaton("default", usernames)
			if err != nil {
				// Fall back to CPU on error
				if af.acMatcher.MatchUsernames(usernameStrs) {
					return true
				}
			} else {
				for _, patternIDs := range results {
					if len(patternIDs) > 0 {
						return true
					}
				}
			}
		} else {
			// GPU automaton not built, use CPU
			if af.acMatcher.MatchUsernames(usernameStrs) {
				return true
			}
		}
	}

	if len(af.phoneACPatterns) > 0 && af.matchPhoneWildcards(usernamesToPhoneDigits(usernameStrs), true) {
		return true
	}

	// Exact PhoneNumber matching: use CPU PhoneNumberMatcher (bloom+hash, O(1) ~90ns)
	// Only for exact phone number patterns (no wildcards) - LI use case
	if af.phoneMatcher.Size() > 0 && len(usernameStrs) > 0 {
		for _, username := range usernameStrs {
			if _, ok := af.phoneMatcher.Match(filtering.NormalizeObservedPhone(username)); ok {
				return true
			}
		}
	}

	// SIPURI matching via GPU (if we have those filters and GPU automaton is built)
	if len(af.sipURIs) > 0 && af.gpuSIPURIACBuilt {
		sipURIValues := make([][]byte, 0, 6)
		for _, v := range sipHeaders.identityValues() {
			if uri := voip.ExtractURIFromHeaderBytes(v); uri != "" {
				sipURIValues = append(sipURIValues, []byte(uri))
			}
		}

		if len(sipURIValues) > 0 {
			// Use GPU backend's MatchWithAutomaton with pre-built SIPURI AC automaton
			results, err := backend.MatchWithAutomaton("sipuri", sipURIValues)
			if err != nil {
				// Fall back to CPU on error
				uriStrs := make([]string, len(sipURIValues))
				for i, u := range sipURIValues {
					uriStrs[i] = string(u)
				}
				if af.sipURIMatcher.MatchUsernames(uriStrs) {
					return true
				}
			} else {
				// Check if any URI matched
				for _, patternIDs := range results {
					if len(patternIDs) > 0 {
						return true
					}
				}
			}
		}
	} else if len(af.sipURIs) > 0 {
		// GPU automaton not built, use CPU
		sipURIValues := make([]string, 0, 6)
		for _, v := range sipHeaders.identityValues() {
			if uri := voip.ExtractURIFromHeaderBytes(v); uri != "" {
				sipURIValues = append(sipURIValues, uri)
			}
		}
		if af.sipURIMatcher.MatchUsernames(sipURIValues) {
			return true
		}
	}

	return false
}

// matchWithCPU uses Aho-Corasick for SIP users and PhoneNumberMatcher for phone numbers
// Runs separate matching passes for SIPUser, PhoneNumber, and SIPURI
// Only runs each pass if filters of that type exist (typical case: single pass)
func (af *ApplicationFilter) matchWithCPU(payload string) bool {
	return af.matchSIPHeadersWithCPU(extractSIPHeaders([]byte(payload)))
}

func (af *ApplicationFilter) matchSIPHeadersWithCPU(sipHeaders sipHeaders) bool {

	// Extract usernames once for both SIPUser and PhoneNumber matching.
	// Cover all identity-bearing headers (From/To/P-Asserted-Identity/
	// P-Preferred-Identity/P-Called-Party-ID/Request-URI) so the target matches
	// whether it is the originator or the recipient of this message.
	var usernames []string
	if len(af.sipUsers) > 0 || len(af.phoneNumbers) > 0 {
		usernames = make([]string, 0, 6)
		for _, v := range sipHeaders.identityValues() {
			if user := voip.ExtractUserFromHeaderBytes(v); user != "" {
				usernames = append(usernames, user)
			}
		}
	}

	// Raw SIP user matching through its separate Aho-Corasick automaton.
	if len(af.acPatterns) > 0 && len(usernames) > 0 {
		if af.acMatcher.MatchUsernames(usernames) {
			return true
		}
	}

	if len(af.phoneACPatterns) > 0 && af.matchPhoneWildcards(usernamesToPhoneDigits(usernames), false) {
		return true
	}

	// Exact PhoneNumber matching: use PhoneNumberMatcher for LI-optimized suffix matching
	// Uses bloom filter for fast rejection (99%+ of non-matches in ~10ns)
	// Only for exact phone number patterns (no wildcards) - LI use case
	if af.phoneMatcher.Size() > 0 && len(usernames) > 0 {
		for _, username := range usernames {
			if _, ok := af.phoneMatcher.Match(filtering.NormalizeObservedPhone(username)); ok {
				return true
			}
		}
	}

	// SIPURI matching: extract user@domain, use exact/contains matching
	// Only run if we have SIPURI filters
	if len(af.sipURIs) > 0 {
		sipURIValues := make([]string, 0, 6)
		for _, v := range sipHeaders.identityValues() {
			if uri := voip.ExtractURIFromHeaderBytes(v); uri != "" {
				sipURIValues = append(sipURIValues, uri)
			}
		}

		// Use separate Aho-Corasick matcher for SIPURI matching
		if af.sipURIMatcher.MatchUsernames(sipURIValues) {
			return true
		}
	}

	return false
}

func usernamesToPhoneDigits(usernames []string) []string {
	digits := make([]string, 0, len(usernames))
	for _, username := range usernames {
		if number := filtering.NormalizeObservedPhone(username); number != "" {
			digits = append(digits, number)
		}
	}
	return digits
}

func (af *ApplicationFilter) matchPhoneWildcards(numbers []string, useGPU bool) bool {
	if len(numbers) == 0 || len(af.phoneACPatterns) == 0 {
		return false
	}
	if useGPU && af.gpuPhoneACBuilt && af.gpuAccel != nil {
		if backend := af.gpuAccel.Backend(); backend != nil {
			input := make([][]byte, len(numbers))
			for i, number := range numbers {
				input[i] = []byte(number)
			}
			results, err := backend.MatchWithAutomaton("phone", input)
			if err == nil {
				for _, ids := range results {
					if len(ids) > 0 {
						return true
					}
				}
				return false
			}
		}
	}
	return af.phoneACMatcher.MatchUsernames(numbers)
}

// sipHeaders holds parsed SIP header values
type sipHeaders struct {
	from               []byte
	to                 []byte
	pAssertedIdentity  []byte
	pPreferredIdentity []byte // Caller identity on originating (MO) legs
	pCalledPartyID     []byte // Callee identity on terminating (MT) legs
	requestURI         []byte // Request-URI from the request line (callee target)
	authorization      []byte // For IMSI extraction
	contact            []byte // For IMEI extraction
}

// identityValues returns the SIP header/URI values that may carry a target
// identity, so the target matches whether it appears as the originator
// (From / P-Asserted-Identity / P-Preferred-Identity) or the recipient
// (To / P-Called-Party-ID / Request-URI). Empty values are omitted.
func (h sipHeaders) identityValues() [][]byte {
	candidates := [][]byte{
		h.from,
		h.to,
		h.pAssertedIdentity,
		h.pPreferredIdentity,
		h.pCalledPartyID,
		h.requestURI,
	}
	vals := make([][]byte, 0, len(candidates))
	for _, v := range candidates {
		if len(v) > 0 {
			vals = append(vals, v)
		}
	}
	return vals
}

// extractSIPHeaders extracts the identity-bearing headers (From, To,
// P-Asserted-Identity, P-Preferred-Identity, P-Called-Party-ID), the
// Request-URI, plus Authorization/Contact from a SIP message.
// This is a fast, zero-allocation parser for filtering.
func extractSIPHeaders(payload []byte) sipHeaders {
	var headers sipHeaders
	firstLine := true
	for lineStart := 0; lineStart <= len(payload); {
		lineEnd := bytes.IndexByte(payload[lineStart:], '\n')
		if lineEnd < 0 {
			lineEnd = len(payload)
		} else {
			lineEnd += lineStart
		}
		line := payload[lineStart:lineEnd]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}

		if len(line) == 0 {
			// Empty line marks end of headers
			break
		}
		if firstLine {
			headers.requestURI = extractRequestURI(line)
			firstLine = false
			if lineEnd == len(payload) {
				break
			}
			lineStart = lineEnd + 1
			continue
		}

		// Check for From header (case-insensitive)
		if hasASCIIFoldPrefix(line, "From:") {
			headers.from = extractHeaderValue(line)
			goto nextLine
		}
		// Short form: f:
		if len(line) >= 2 && (line[0] == 'f' || line[0] == 'F') && line[1] == ':' {
			headers.from = extractHeaderValue(line)
			goto nextLine
		}

		// Check for To header (case-insensitive)
		if hasASCIIFoldPrefix(line, "To:") {
			headers.to = extractHeaderValue(line)
			goto nextLine
		}
		// Short form: t:
		if len(line) >= 2 && (line[0] == 't' || line[0] == 'T') && line[1] == ':' {
			headers.to = extractHeaderValue(line)
			goto nextLine
		}

		// Check for P-Asserted-Identity header (case-insensitive)
		if hasASCIIFoldPrefix(line, "P-Asserted-Identity:") {
			headers.pAssertedIdentity = extractHeaderValue(line)
			goto nextLine
		}

		// Check for P-Preferred-Identity header (case-insensitive)
		if hasASCIIFoldPrefix(line, "P-Preferred-Identity:") {
			headers.pPreferredIdentity = extractHeaderValue(line)
			goto nextLine
		}

		// Check for P-Called-Party-ID header (case-insensitive)
		if hasASCIIFoldPrefix(line, "P-Called-Party-ID:") {
			headers.pCalledPartyID = extractHeaderValue(line)
			goto nextLine
		}

		// Check for Authorization header (case-insensitive)
		if hasASCIIFoldPrefix(line, "Authorization:") {
			headers.authorization = extractHeaderValue(line)
			goto nextLine
		}

		// Check for Contact header (case-insensitive)
		if hasASCIIFoldPrefix(line, "Contact:") {
			headers.contact = extractHeaderValue(line)
			goto nextLine
		}
		// Short form: m: (Contact can be abbreviated as m in SIP)
		if len(line) >= 2 && (line[0] == 'm' || line[0] == 'M') && line[1] == ':' {
			headers.contact = extractHeaderValue(line)
		}

	nextLine:
		if lineEnd == len(payload) {
			break
		}
		lineStart = lineEnd + 1
	}

	return headers
}

func hasASCIIFoldPrefix(value []byte, prefix string) bool {
	if len(value) < len(prefix) {
		return false
	}
	for i := range len(prefix) {
		a, b := value[i], prefix[i]
		if a >= 'A' && a <= 'Z' {
			a += 'a' - 'A'
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

func extractRequestURI(line []byte) []byte {
	var fields [4][]byte
	count := 0
	for i := 0; i < len(line); {
		for i < len(line) {
			width, space := fieldSpaceWidth(line[i:])
			if !space {
				break
			}
			i += width
		}
		if i == len(line) {
			break
		}
		start := i
		for i < len(line) {
			width, space := fieldSpaceWidth(line[i:])
			if space {
				break
			}
			i += width
		}
		if count == len(fields) {
			return nil
		}
		fields[count] = line[start:i]
		count++
	}
	if count == 3 && bytes.HasPrefix(fields[2], []byte("SIP/")) {
		return fields[1]
	}
	return nil
}

func fieldSpaceWidth(value []byte) (int, bool) {
	b := value[0]
	if b < utf8.RuneSelf {
		return 1, b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\v' || b == '\f'
	}
	r, width := utf8.DecodeRune(value)
	return width, r != utf8.RuneError && unicode.IsSpace(r)
}

// extractHeaderValue extracts the value part of a SIP header (after the colon)
func extractHeaderValue(line []byte) []byte {
	colonIdx := bytes.IndexByte(line, ':')
	if colonIdx == -1 || colonIdx >= len(line)-1 {
		return nil
	}

	// Skip colon and any leading whitespace
	value := line[colonIdx+1:]

	// Trim leading/trailing whitespace
	return bytes.TrimSpace(value)
}

// matchIPAddress checks if packet source or destination IP matches any filter
// Uses O(1) hash map lookup for exact IPs and O(prefix) radix tree for CIDRs
// Returns matched filter IDs
func (af *ApplicationFilter) matchIPAddress(packet gopacket.Packet) []string {
	netLayer := packet.NetworkLayer()
	if netLayer == nil {
		return nil
	}

	// Get raw IP bytes (4 bytes for IPv4, 16 bytes for IPv6)
	srcIPBytes := netLayer.NetworkFlow().Src().Raw()
	dstIPBytes := netLayer.NetworkFlow().Dst().Raw()

	// Convert to netip.Addr for hash map and radix tree lookups
	srcAddr, srcOk := netip.AddrFromSlice(srcIPBytes)
	dstAddr, dstOk := netip.AddrFromSlice(dstIPBytes)

	var matchedIDs []string
	if srcOk {
		matchedIDs = af.appendIPMatches(matchedIDs, srcAddr)
	}
	if dstOk {
		matchedIDs = af.appendIPMatches(matchedIDs, dstAddr)
	}
	// A predicate may match both endpoints. Preserve every independently
	// matching predicate, including duplicate-address and overlapping prefixes.
	seen := make(map[string]struct{}, len(matchedIDs))
	unique := matchedIDs[:0]
	for _, id := range matchedIDs {
		if _, exists := seen[id]; !exists {
			seen[id] = struct{}{}
			unique = append(unique, id)
		}
	}
	return unique
}

func (af *ApplicationFilter) appendIPMatches(ids []string, addr netip.Addr) []string {
	addr = addr.Unmap()
	if addr.Is4() {
		ids = append(ids, af.exactIPv4[addr]...)
		if af.hasCIDRFilters {
			v4, _, _ := patricia.ParseFromNetIPAddr(addr)
			if v4 != nil {
				ids = af.cidrTreeV4.FindTagsAppend(ids, *v4)
			}
		}
	} else {
		ids = append(ids, af.exactIPv6[addr]...)
		if af.hasCIDRFilters {
			_, v6, _ := patricia.ParseFromNetIPAddr(addr)
			if v6 != nil {
				ids = af.cidrTreeV6.FindTagsAppend(ids, *v6)
			}
		}
	}
	return ids
}

// Boolean-only paths need no attribution allocation or full prefix enumeration.
func (af *ApplicationFilter) matchIPAddressBool(packet gopacket.Packet) bool {
	network := packet.NetworkLayer()
	if network == nil {
		return false
	}
	for _, endpoint := range []gopacket.Endpoint{network.NetworkFlow().Src(), network.NetworkFlow().Dst()} {
		if addr, ok := netip.AddrFromSlice(endpoint.Raw()); ok {
			if _, matched := af.matchSingleIP(addr); matched {
				return true
			}
		}
	}
	return false
}

// matchSingleIP checks if a single IP address matches any filter (exact or CIDR)
// Uses O(1) hash map lookup for exact matches, O(prefix) radix tree for CIDRs
// Returns the matched filter ID if found, empty string otherwise
func (af *ApplicationFilter) matchSingleIP(addr netip.Addr) (string, bool) {
	// Normalize IPv4-mapped IPv6 addresses to plain IPv4
	if addr.Is4In6() {
		addr = addr.Unmap()
	}

	if addr.Is4() {
		// O(1) exact match check
		if filterIDs, found := af.exactIPv4[addr]; found {
			return filterIDs[0], true
		}

		// O(prefix) CIDR match check via radix tree
		if af.hasCIDRFilters {
			ipv4Addr, _, _ := patricia.ParseFromNetIPAddr(addr)
			if ipv4Addr != nil {
				if found, filterID := af.cidrTreeV4.FindDeepestTag(*ipv4Addr); found {
					return filterID, true
				}
			}
		}
	} else {
		// O(1) exact match check
		if filterIDs, found := af.exactIPv6[addr]; found {
			return filterIDs[0], true
		}

		// O(prefix) CIDR match check via radix tree
		if af.hasCIDRFilters {
			_, ipv6Addr, _ := patricia.ParseFromNetIPAddr(addr)
			if ipv6Addr != nil {
				if found, filterID := af.cidrTreeV6.FindDeepestTag(*ipv6Addr); found {
					return filterID, true
				}
			}
		}
	}

	return "", false
}

// detectPacket isolates native file protocol state before any cached result or
// promotion can gate selector parsing. Live/legacy packets keep the same lookup.
func (af *ApplicationFilter) detectPacket(packet gopacket.Packet) *signatures.DetectionResult {
	scope := capture.PacketObservationScope(packet)
	if scope.InputFile() == "" {
		_, argumentKnown := scope.FileArgumentIndex()
		_, sectionKnown := scope.FileSectionID()
		_, interfaceKnown := scope.FileInterfaceID()
		if argumentKnown || sectionKnown || interfaceKnown {
			logger.Error("Refused protocol detection with missing physical file identity")
			return nil
		}
		return af.detector.Detect(packet)
	}
	result, err := af.detector.DetectScoped(scope, packet)
	if err != nil {
		logger.Error("Refused protocol detection with invalid physical file identity", "error", err)
		return nil
	}
	return result
}

// isSIPPacket gates every route into SIP identity extraction.
func (af *ApplicationFilter) isSIPPacket(packet gopacket.Packet) bool {
	// Use centralized detector for accurate protocol detection
	// This replaces unreliable port-based heuristics
	result := af.detectPacket(packet)
	if result == nil {
		return false
	}

	return result.Protocol == "SIP"
}

// matchDNSPacket checks if a packet is DNS and matches domain filters.
// Returns true if the packet is DNS and matches at least one filter, along with matched filter IDs.
func (af *ApplicationFilter) matchDNSPacket(packet gopacket.Packet) (bool, []string) {
	// First check if this is a DNS packet using the detector
	result := af.detectPacket(packet)
	if result == nil || result.Protocol != "DNS" {
		return false, nil
	}

	// Parse DNS layer to get query/response domains
	dnsLayer := packet.Layer(layers.LayerTypeDNS)
	if dnsLayer == nil {
		return false, nil
	}

	dns, ok := dnsLayer.(*layers.DNS)
	if !ok {
		return false, nil
	}

	// Collect all domain names from queries and answers
	var domains []string

	// Extract query names
	for _, question := range dns.Questions {
		if len(question.Name) > 0 {
			domains = append(domains, string(question.Name))
		}
	}

	// Extract answer names (for responses)
	for _, answer := range dns.Answers {
		if len(answer.Name) > 0 {
			domains = append(domains, string(answer.Name))
		}
		// Also extract CNAME targets
		if answer.Type == layers.DNSTypeCNAME && len(answer.CNAME) > 0 {
			domains = append(domains, string(answer.CNAME))
		}
	}

	if len(domains) == 0 {
		return false, nil
	}

	// Match domains against filters
	var matchedFilterIDs []string
	seen := make(map[string]bool) // Deduplicate filter IDs

	for _, domain := range domains {
		if matched, filterIDs := af.dnsMatcher.MatchDomain(domain); matched {
			for _, id := range filterIDs {
				if !seen[id] {
					seen[id] = true
					matchedFilterIDs = append(matchedFilterIDs, id)
				}
			}
		}
	}

	return len(matchedFilterIDs) > 0, matchedFilterIDs
}

// matchEmailPacket checks if a packet is an email protocol (SMTP, POP3, IMAP) and matches email filters.
// Returns true if the packet is email and matches at least one filter, along with matched filter IDs.
func (af *ApplicationFilter) matchEmailPacket(packet gopacket.Packet) (bool, []string) {
	// First check if this is an email protocol packet using the detector
	result := af.detectPacket(packet)
	if result == nil {
		return false, nil
	}

	// Check for email protocols
	switch result.Protocol {
	case "SMTP", "POP3", "IMAP":
		// Email protocol detected
	default:
		return false, nil
	}

	// Get packet payload for field extraction
	appLayer := packet.ApplicationLayer()
	if appLayer == nil {
		return false, nil
	}
	payload := appLayer.LayerContents()
	if len(payload) == 0 {
		return false, nil
	}

	// Extract email fields based on protocol
	var sender, recipient, subject string

	switch result.Protocol {
	case "SMTP":
		sender, recipient, subject = af.extractSMTPFields(payload, result.Metadata)
	case "POP3", "IMAP":
		// POP3/IMAP field extraction can be added later
		// For now, just match based on detected protocol
	}

	// If no fields extracted, check if this is a protocol we should pass through
	// when we have email filters (to support session-based filtering at processor)
	if sender == "" && recipient == "" && subject == "" {
		return false, nil
	}

	// Match against email filters
	var matchedFilterIDs []string
	seen := make(map[string]bool)

	// Match sender address
	if sender != "" {
		if matched, filterIDs := af.emailMatcher.MatchAddress(sender); matched {
			for _, id := range filterIDs {
				if !seen[id] {
					seen[id] = true
					matchedFilterIDs = append(matchedFilterIDs, id)
				}
			}
		}
	}

	// Match recipient address
	if recipient != "" {
		if matched, filterIDs := af.emailMatcher.MatchAddress(recipient); matched {
			for _, id := range filterIDs {
				if !seen[id] {
					seen[id] = true
					matchedFilterIDs = append(matchedFilterIDs, id)
				}
			}
		}
	}

	// Match subject
	if subject != "" {
		if matched, filterIDs := af.emailMatcher.MatchSubject(subject); matched {
			for _, id := range filterIDs {
				if !seen[id] {
					seen[id] = true
					matchedFilterIDs = append(matchedFilterIDs, id)
				}
			}
		}
	}

	return len(matchedFilterIDs) > 0, matchedFilterIDs
}

// matchTLSPacket checks if a packet is TLS and matches TLS filters (SNI, JA3, JA3S, JA4).
// Returns true if the packet is TLS and matches at least one filter, along with matched filter IDs.
func (af *ApplicationFilter) matchTLSPacket(packet gopacket.Packet) (bool, []string) {
	// First check if this is a TLS packet using the detector
	result := af.detectPacket(packet)
	if result == nil || result.Protocol != "TLS" {
		return false, nil
	}

	// Parse TLS handshake to extract metadata
	if af.tlsParser == nil {
		return false, nil
	}

	tlsMetadata := af.tlsParser.Parse(packet)
	if tlsMetadata == nil {
		return false, nil
	}

	// A retry has the ServerHello wire format and its own JA3S, but does not
	// establish a session. Only complete hello messages carry selector fields.
	if tlsMetadata.HandshakeType != "ClientHello" && tlsMetadata.HandshakeType != "ServerHello" && tlsMetadata.HandshakeType != "HelloRetryRequest" {
		return false, nil
	}

	// Match against TLS filters using the TLS matcher
	// ClientHello: has SNI, JA3, JA4
	// ServerHello: has JA3S
	matched, filterIDs := af.tlsMatcher.MatchTLSHandshake(
		tlsMetadata.SNI,
		tlsMetadata.JA3Fingerprint,
		tlsMetadata.JA3SFingerprint,
		tlsMetadata.JA4Fingerprint,
	)

	return matched, filterIDs
}

// extractSMTPFields extracts sender, recipient, and subject from SMTP packet payload.
// Uses detector metadata when available, falls back to payload parsing.
func (af *ApplicationFilter) extractSMTPFields(payload []byte, metadata map[string]interface{}) (sender, recipient, subject string) {
	payloadStr := string(payload)

	// Check detector metadata for command type and args
	if metadata != nil {
		if msgType, ok := metadata["type"].(string); ok && msgType == "command" {
			if cmd, ok := metadata["command"].(string); ok {
				if args, ok := metadata["args"].(string); ok {
					switch cmd {
					case "MAIL", "MAIL FROM":
						sender = extractEmailAddress(args)
					case "RCPT", "RCPT TO":
						recipient = extractEmailAddress(args)
					}
				}
			}
			return
		}
	}

	// Parse payload directly for commands
	upperPayload := bytes.ToUpper(payload[:min(20, len(payload))])

	if bytes.HasPrefix(upperPayload, []byte("MAIL FROM:")) {
		// Extract sender from MAIL FROM:<addr>
		colonIdx := bytes.IndexByte(payload, ':')
		if colonIdx != -1 && colonIdx < len(payload)-1 {
			sender = extractEmailAddress(string(payload[colonIdx+1:]))
		}
	} else if bytes.HasPrefix(upperPayload, []byte("RCPT TO:")) {
		// Extract recipient from RCPT TO:<addr>
		colonIdx := bytes.IndexByte(payload, ':')
		if colonIdx != -1 && colonIdx < len(payload)-1 {
			recipient = extractEmailAddress(string(payload[colonIdx+1:]))
		}
	} else if isSubjectHeader(payloadStr) {
		// Extract subject from Subject: header line
		subject = extractSubjectLine(payloadStr)
	}

	return
}

// extractEmailAddress extracts an email address from an SMTP command argument.
// Handles formats like: <user@example.com>, "Name" <user@example.com>, user@example.com
func extractEmailAddress(arg string) string {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return ""
	}

	// Look for angle brackets first: <user@example.com>
	ltIdx := strings.IndexByte(arg, '<')
	if ltIdx != -1 {
		gtIdx := strings.IndexByte(arg[ltIdx:], '>')
		if gtIdx != -1 {
			return strings.TrimSpace(arg[ltIdx+1 : ltIdx+gtIdx])
		}
	}

	// No angle brackets - might be bare address or have trailing params
	// Split on whitespace and take first part
	parts := strings.Fields(arg)
	if len(parts) > 0 {
		addr := parts[0]
		// Remove any trailing >
		addr = strings.TrimSuffix(addr, ">")
		if strings.Contains(addr, "@") {
			return addr
		}
	}

	return ""
}

// isSubjectHeader checks if the payload line is a Subject header.
func isSubjectHeader(payload string) bool {
	upper := strings.ToUpper(payload)
	return strings.HasPrefix(upper, "SUBJECT:")
}

// extractSubjectLine extracts the subject value from a Subject header line.
func extractSubjectLine(payload string) string {
	colonIdx := strings.IndexByte(payload, ':')
	if colonIdx == -1 || colonIdx >= len(payload)-1 {
		return ""
	}

	// Get value after colon, trim whitespace
	subject := strings.TrimSpace(payload[colonIdx+1:])

	// Handle CRLF - take only first line
	if crlfIdx := strings.Index(subject, "\r\n"); crlfIdx != -1 {
		subject = subject[:crlfIdx]
	} else if lfIdx := strings.IndexByte(subject, '\n'); lfIdx != -1 {
		subject = subject[:lfIdx]
	}

	return strings.TrimSpace(subject)
}

// matchIMSIIMEI checks if the packet contains IMSI or IMEI matching any filter.
// Returns true if either IMSI or IMEI matches.
func (af *ApplicationFilter) matchIMSIIMEI(payload []byte) bool {
	return af.matchIMSIIMEIHeaders(extractSIPHeaders(payload))
}

func (af *ApplicationFilter) matchIMSIIMEIHeaders(sipHeaders sipHeaders) bool {
	// Extract and match IMSI
	if len(af.imsiFilters) > 0 {
		imsi := voip.ExtractIMSI(string(sipHeaders.authorization), string(sipHeaders.pAssertedIdentity))
		if imsi != "" {
			if _, found := af.imsiFilters[imsi]; found {
				return true
			}
		}
	}

	// Extract and match IMEI
	if len(af.imeiFilters) > 0 {
		imei := voip.ExtractIMEI(string(sipHeaders.contact))
		if imei != "" {
			if _, found := af.imeiFilters[imei]; found {
				return true
			}
		}
	}

	return false
}

// matchIMSIIMEIWithIDs checks if the packet contains IMSI or IMEI matching any filter.
// Returns matched filter IDs for LI correlation.
func (af *ApplicationFilter) matchIMSIIMEIWithIDs(payload []byte) []string {
	return af.matchIMSIIMEIHeadersWithIDs(extractSIPHeaders(payload))
}

func (af *ApplicationFilter) matchIMSIIMEIHeadersWithIDs(sipHeaders sipHeaders) []string {
	var matchedFilterIDs []string

	// Extract and match IMSI
	if len(af.imsiFilters) > 0 {
		imsi := voip.ExtractIMSI(string(sipHeaders.authorization), string(sipHeaders.pAssertedIdentity))
		if imsi != "" {
			if filterID, found := af.imsiFilters[imsi]; found {
				matchedFilterIDs = append(matchedFilterIDs, filterID)
			}
		}
	}

	// Extract and match IMEI
	if len(af.imeiFilters) > 0 {
		imei := voip.ExtractIMEI(string(sipHeaders.contact))
		if imei != "" {
			if filterID, found := af.imeiFilters[imei]; found {
				matchedFilterIDs = append(matchedFilterIDs, filterID)
			}
		}
	}

	return matchedFilterIDs
}

// normalizeIdentifier extracts digits from a pattern and validates the length.
// Used for IMSI (15 digits) and IMEI (14-15 digits) normalization.
// Returns empty string if the number of digits doesn't match expectedLen.
func normalizeIdentifier(pattern string, expectedLen int) string {
	var digits strings.Builder
	for _, c := range pattern {
		if c >= '0' && c <= '9' {
			digits.WriteRune(c)
		}
	}
	result := digits.String()
	if len(result) != expectedLen {
		return ""
	}
	return result
}

// AdvanceObservation accepts every raw observation before selection can return early.
func (af *ApplicationFilter) AdvanceObservation(at time.Time) {
	af.mu.RLock()
	defer af.mu.RUnlock()
	if af.detector != nil {
		af.detector.AdvanceObservation(at)
	}
}

// ResetCaptureAnalysis begins an explicit pass after the capture owner has
// joined the previous queue consumers and protocol callbacks. Matcher policy,
// immutable selection lifetimes, accelerator resources and detector cumulative
// counters survive; only pass-owned replay detection and promotion state resets.
func (af *ApplicationFilter) ResetCaptureAnalysis() error {
	af.admissionMu.Lock()
	defer af.admissionMu.Unlock()
	af.mu.Lock()
	defer af.mu.Unlock()
	if af.policyClosed {
		return errors.New("application filter is closed")
	}
	if !af.ownsDetector || af.detector == nil {
		return errors.New("capture analysis reset requires an owned replay detector")
	}
	return af.detector.ResetReplayAnalysis()
}

// Close joins the owned detector and releases accelerator resources.
func (af *ApplicationFilter) Close() {
	af.admissionMu.Lock()
	af.mu.Lock()
	accelerator := af.gpuAccel
	af.gpuAccel = nil
	af.policyClosed = true
	af.policyGeneration++
	af.mu.Unlock()
	af.admissionMu.Unlock()
	if af.ownsDetector && af.detector != nil {
		af.detector.Shutdown()
	}
	if accelerator != nil {
		if err := accelerator.Close(); err != nil {
			logger.Error("Close application filter accelerator", "error", err)
		}
	}
}

// SetAdmissionObserver installs one synchronous observer and publishes the
// current authoritative snapshot before returning. It is configured before
// capture starts. Callback errors must leave desired policy recorded for retry.
// Callbacks may query matching state but must not reenter policy mutations.
func (af *ApplicationFilter) SetAdmissionObserver(observer func([]netip.Prefix, bool) error) error {
	af.admissionMu.Lock()
	defer af.admissionMu.Unlock()
	af.mu.Lock()
	if observer != nil && af.admissionPreparer != nil {
		af.mu.Unlock()
		return errors.New("transactional application admission preparer is already installed")
	}
	af.admissionObserver = observer
	af.policyGeneration++
	prefixes, noFilters := af.admissionSnapshotLocked()
	af.mu.Unlock()
	if observer != nil {
		return observer(prefixes, noFilters)
	}
	return nil
}
func (af *ApplicationFilter) publishAdmissionAndUnlock() {
	af.policyGeneration++
	observer := af.admissionObserver
	prefixes, noFilters := af.admissionSnapshotLocked()
	af.mu.Unlock()
	if observer != nil {
		if err := observer(prefixes, noFilters); err != nil {
			logger.Error("Media admission selector publication is incomplete", "error", err)
		}
	}
}
func (af *ApplicationFilter) admissionSnapshotLocked() ([]netip.Prefix, bool) {
	prefixes := make([]netip.Prefix, 0, len(af.ipAddresses))
	for _, pattern := range af.ipAddresses {
		if prefix, err := netip.ParsePrefix(pattern); err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(pattern); err == nil {
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return prefixes, af.allowsUnfilteredLocked()
}
