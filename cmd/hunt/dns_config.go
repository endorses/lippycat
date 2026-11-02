//go:build hunter || all

package hunt

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var hunterDNSPortsSetting = cmdutil.StringSetting{Key: "hunter.dns.ports", Flag: "dns-port", Environment: "LIPPYCAT_HUNTER_DNS_PORTS", Default: "53"}
var hunterDNSUDPOnlySetting = cmdutil.BoolSetting{Key: "hunter.dns.udp_only", Flag: "udp-only", Environment: "LIPPYCAT_HUNTER_DNS_UDP_ONLY"}

// Preserve the shared DNS analyzer's established configuration key.
var hunterDNSTunnelingSetting = cmdutil.BoolSetting{Key: "dns.detect_tunneling", Flag: "detect-tunneling", Environment: "LIPPYCAT_DNS_DETECT_TUNNELING", Default: true}

type hunterDNSConfig struct {
	Ports                    []uint16
	UDPOnly, DetectTunneling bool
}

func validateHunterDNSMode(v *viper.Viper, flags *pflag.FlagSet) error {
	if _, err := resolveHunterDNSConfig(v, flags); err != nil {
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
	}
	return nil
}

func (c hunterDNSConfig) applyForwardingConfig(config *hunter.Config) {
	if config.ForwardMode == "events" {
		config.DNSEvents = &hunter.DNSEventConfig{Ports: append([]uint16(nil), c.Ports...), UDPOnly: c.UDPOnly}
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
	return result, err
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
