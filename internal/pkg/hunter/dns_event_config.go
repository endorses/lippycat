//go:build hunter || all

package hunter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"

	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
)

// DNSEventConfig installs completed-message selection. Zero MaxSessions inherits
// the runtime's existing connection bound. A positive MaxRetainedBytes bounds
// active framing/provenance ownership; zero preserves the legacy internal profile.
type DNSEventConfig struct {
	Ports            []uint16
	UDPOnly          bool
	MaxSessions      int
	MaxRetainedBytes uint64 `json:",omitempty"`
}

func (c *DNSEventConfig) Validate() error {
	if c == nil {
		return nil
	}
	if len(c.Ports) == 0 {
		return fmt.Errorf("DNS event ports must not be empty")
	}
	for _, port := range c.Ports {
		if port == 0 {
			return fmt.Errorf("DNS event ports must be nonzero")
		}
	}
	if c.MaxSessions < 0 {
		return fmt.Errorf("DNS event maximum sessions must be non-negative")
	}
	return c.parserConfig(nil).Validate()
}
func normalizeDNSEventConfig(config Config) (Config, error) {
	if config.DNSEvents == nil {
		return config, nil
	}
	if config.ForwardMode != "events" || config.HTTPEvents != nil || config.HTTPPacketProcessorFactory != nil || config.VoIPMode || config.EventFallbackToPackets {
		return config, fmt.Errorf("DNS event selection requires exclusive event forwarding mode")
	}
	owned := *config.DNSEvents
	if err := owned.Validate(); err != nil {
		return config, err
	}
	owned.Ports = slices.Clone(owned.Ports)
	slices.Sort(owned.Ports)
	owned.Ports = slices.Compact(owned.Ports)
	supplied := config.EventAnalysis != nil
	policy, err := eventconfig.Resolve(config.EventAnalysis)
	if err != nil {
		return config, fmt.Errorf("DNS event analysis configuration: %w", err)
	}
	dns := policy.EffectiveDNS()
	if supplied {
		ports := slices.Clone(dns.Ports)
		slices.Sort(ports)
		ports = slices.Compact(ports)
		if !slices.Equal(owned.Ports, ports) {
			return config, fmt.Errorf("DNS event ports must match DNS analysis policy ports")
		}
	}
	dns.Ports = slices.Clone(owned.Ports)
	if dns.QueryCorrelation == nil {
		defaults := dnscapture.DefaultCorrelationConfig()
		dns.QueryCorrelation = &defaults
	}
	policy.DNS = &dns
	config.EventAnalysis = policy
	config.DNSEvents = &owned
	return config, nil
}
func (c *DNSEventConfig) parserConfig(selector eventanalysis.DNSMessageSelector) *eventanalysis.DNSConfig {
	return &eventanalysis.DNSConfig{UDPOnly: c.UDPOnly, Selector: selector, MaxRetainedBytes: c.MaxRetainedBytes}
}
func (h *Hunter) dnsEventAnalysisFingerprint(base string) string {
	if h.config.DNSEvents == nil {
		return base
	}
	encoded, err := json.Marshal(struct {
		DNS                        *DNSEventConfig
		NoFilterPolicy, CaptureBPF string
	}{h.config.DNSEvents, h.config.NoFilterPolicy, h.config.BPFFilter})
	if err != nil {
		panic(fmt.Sprintf("encode DNS event selection configuration: %v", err))
	}
	revision := "dns-completed-selection-v2"
	if h.config.DNSEvents.UDPOnly {
		revision = "dns-completed-selection-v1" // TCP framing is unavailable in this profile.
	}
	sum := sha256.Sum256(append([]byte(base+"\x00"+revision+"\x00"), encoded...))
	return revision + ":" + hex.EncodeToString(sum[:])
}
func dnsEventFilterCatalog(requested []string) []string {
	catalog := concreteCaptureFilterCatalog(requested, false, false, true, false)
	result := catalog[:0]
	for _, kind := range catalog {
		if kind == "bpf" || kind == "ip_address" || kind == "dns_domain" {
			result = append(result, kind)
		}
	}
	return result
}
