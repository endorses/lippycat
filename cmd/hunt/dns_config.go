//go:build hunter || all

package hunt

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var hunterDNSConfigFlags *pflag.FlagSet

var hunterDNSPortsSetting = cmdutil.StringSetting{Key: "hunter.dns.ports", Flag: "dns-port", Environment: "LIPPYCAT_HUNTER_DNS_PORTS", Default: "53"}
var hunterDNSUDPOnlySetting = cmdutil.BoolSetting{Key: "hunter.dns.udp_only", Flag: "udp-only", Environment: "LIPPYCAT_HUNTER_DNS_UDP_ONLY"}

// These defaults preserve the existing runtime session bound and provide an
// operator-configurable logical framing budget; they are not performance gates.
var hunterDNSBufferBytesSetting = cmdutil.CountSetting{Key: "hunter.dns.buffer_bytes", Flag: "dns-buffer-bytes", Environment: "LIPPYCAT_HUNTER_DNS_BUFFER_BYTES", Default: 64 << 20}
var hunterDNSMaxSessionsSetting = cmdutil.CountSetting{Key: "hunter.dns.max_sessions", Flag: "dns-max-sessions", Environment: "LIPPYCAT_HUNTER_DNS_MAX_SESSIONS", Default: 100000}

// Preserve the shared DNS analyzer's established configuration key.
var hunterDNSTunnelingSetting = cmdutil.BoolSetting{Key: "dns.detect_tunneling", Flag: "detect-tunneling", Environment: "LIPPYCAT_DNS_DETECT_TUNNELING", Default: true}

type hunterDNSConfig struct {
	Ports                    []uint16
	UDPOnly, DetectTunneling bool
	BufferBytes, MaxSessions int
}

func validateHunterDNSMode(v *viper.Viper, flags *pflag.FlagSet) error {
	effective, err := resolveHunterDNSConfig(v, flags)
	if err != nil {
		return err
	}
	if err := validateHunterDNSAnalysisPorts(v, flags, effective.Ports); err != nil {
		return err
	}
	mode, err := hunterForwardModeSetting.Resolve(v, flags)
	if err != nil {
		return err
	}
	if strings.EqualFold(mode, "events") {
		fallback, err := eventFallbackSetting.Resolve(v, flags)
		if err != nil {
			return err
		}
		if fallback {
			return fmt.Errorf("DNS event selection does not support packet fallback")
		}
		return effective.eventProcessorConfig().Validate()
	}
	for _, setting := range []cmdutil.CountSetting{hunterDNSBufferBytesSetting, hunterDNSMaxSessionsSetting} {
		if dnsResourceSettingExplicit(v, flags, setting) {
			return fmt.Errorf("%s requires DNS event forwarding mode", setting.Key)
		}
	}
	return nil
}

func (c hunterDNSConfig) applyForwardingConfig(config *hunter.Config) {
	if config.ForwardMode == "events" {
		config.DNSEvents = c.eventProcessorConfig()
	}
}

func resolveHunterDNSConfig(v *viper.Viper, flags *pflag.FlagSet) (hunterDNSConfig, error) {
	var result hunterDNSConfig
	text, err := hunterDNSPortsSetting.Resolve(v, flags)
	if err != nil {
		return result, err
	}
	result.Ports, err = parseHunterDNSPorts(text)
	if err != nil {
		return result, err
	}
	result.UDPOnly, err = hunterDNSUDPOnlySetting.Resolve(v, flags)
	if err != nil {
		return result, err
	}
	result.DetectTunneling, err = hunterDNSTunnelingSetting.Resolve(v, flags)
	if err != nil {
		return result, err
	}
	for _, item := range []struct {
		setting cmdutil.CountSetting
		target  *int
	}{{hunterDNSBufferBytesSetting, &result.BufferBytes}, {hunterDNSMaxSessionsSetting, &result.MaxSessions}} {
		value, err := item.setting.Resolve(v, flags)
		if err != nil {
			return result, err
		}
		if value <= 0 {
			return result, fmt.Errorf("%s must be positive", item.setting.Key)
		}
		*item.target = value
	}
	return result, nil
}

func parseHunterDNSPorts(text string) ([]uint16, error) {
	invalid := func() ([]uint16, error) {
		return nil, fmt.Errorf("%s must contain distinct decimal ports from 1 through 65535", hunterDNSPortsSetting.Key)
	}
	count := strings.Count(text, ",") + 1
	if count > 65535 {
		return invalid()
	}
	ports := make([]uint16, 0, count)
	seen := make(map[uint16]bool, count)
	for {
		part, rest, more := strings.Cut(text, ",")
		part = strings.TrimSpace(part)
		if part == "" || strings.ContainsFunc(part, func(r rune) bool { return r < '0' || r > '9' }) {
			return invalid()
		}
		port, err := strconv.ParseUint(part, 10, 16)
		if err != nil || port == 0 || seen[uint16(port)] {
			return invalid()
		}
		ports = append(ports, uint16(port))
		seen[uint16(port)] = true
		if !more {
			break
		}
		text = rest
	}
	return ports, nil
}

func (c hunterDNSConfig) apply(config *hunter.Config, canonicalNoticesProvided bool) {
	if config.EventAnalysis == nil {
		policy := eventconfig.Default()
		config.EventAnalysis = &policy
	}
	policy := config.EventAnalysis.EffectiveDNS()
	policy.Ports = append([]uint16(nil), c.Ports...)
	if !canonicalNoticesProvided {
		policy.DetectTunneling = c.DetectTunneling
	}
	config.EventAnalysis.DNS = &policy
}

func (c hunterDNSConfig) eventProcessorConfig() *hunter.DNSEventConfig {
	return &hunter.DNSEventConfig{Ports: append([]uint16(nil), c.Ports...), UDPOnly: c.UDPOnly, MaxSessions: c.MaxSessions, MaxRetainedBytes: uint64(c.BufferBytes)}
}
func dnsResourceSettingExplicit(v *viper.Viper, flags *pflag.FlagSet, setting cmdutil.CountSetting) bool {
	if flags != nil && flags.Lookup(setting.Flag) != nil && flags.Changed(setting.Flag) {
		return true
	}
	if _, present := os.LookupEnv(setting.Environment); present {
		return true
	}
	return v.IsSet(setting.Key) || cmdutil.SelectedConfigExplicitlyNull(v, setting.Key)
}

// The dedicated parser/capture ports remain authoritative. An inherited shared
// analysis-port request must agree rather than being silently overwritten.
func validateHunterDNSAnalysisPorts(v *viper.Viper, flags *pflag.FlagSet, dedicated []uint16) error {
	var ports []uint16
	field := hunterAnalysisField{key: "events.dns.ports", flag: "dns-analysis-ports", target: &ports}
	_, provided, err := hunterAnalysisRaw(v, flags, field)
	if err != nil {
		return field.invalid()
	}
	if !provided {
		return nil
	}
	if err := field.resolve(v, flags); err != nil {
		return err
	}
	expected := make(map[uint16]bool, len(dedicated))
	for _, port := range dedicated {
		expected[port] = true
	}
	selected := make(map[uint16]bool, len(ports))
	for _, port := range ports {
		selected[port] = true
	}
	if len(expected) != len(selected) {
		return fmt.Errorf("events.dns.ports conflicts with hunter.dns.ports")
	}
	for port := range selected {
		if !expected[port] {
			return fmt.Errorf("events.dns.ports conflicts with hunter.dns.ports")
		}
	}
	return nil
}
