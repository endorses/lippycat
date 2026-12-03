//go:build hunter || all

package hunt

import (
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var hunterDNSConfigFlags *pflag.FlagSet

// Preserve the shared DNS analyzer's established configuration key.
var hunterDNSTunnelingSetting = cmdutil.BoolSetting{Key: "dns.detect_tunneling", Flag: "detect-tunneling", Environment: "LIPPYCAT_DNS_DETECT_TUNNELING", EnvironmentPrefix: "LIPPYCAT", Default: true}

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
	return effective.resources().ValidateForForwarding(v, flags, mode)
}

func (c hunterDNSConfig) applyForwardingConfig(config *hunter.Config) {
	if config.ForwardMode == "events" {
		config.DNSEvents = c.eventProcessorConfig()
	}
}

func resolveHunterDNSConfig(v *viper.Viper, flags *pflag.FlagSet) (hunterDNSConfig, error) {
	resources, err := hunterconfig.ResolveDNSResources(v, flags)
	if err != nil {
		return hunterDNSConfig{}, err
	}
	result := hunterDNSConfig{Ports: resources.Ports, UDPOnly: resources.UDPOnly, BufferBytes: resources.BufferBytes, MaxSessions: resources.MaxSessions}
	if hunterCanonicalDNSNoticesProvided(v, flags) {
		result.DetectTunneling, err = dnsNoticesSetting.Resolve(v, flags)
	} else {
		result.DetectTunneling, _, err = resolveHunterLegacyDNSNotices(v, flags)
	}
	if err != nil {
		return result, err
	}
	return result, nil
}

func (c hunterDNSConfig) resources() hunterconfig.DNSResources {
	return hunterconfig.DNSResources{Ports: c.Ports, UDPOnly: c.UDPOnly, BufferBytes: c.BufferBytes, MaxSessions: c.MaxSessions}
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
func (c hunterDNSConfig) packetProcessorConfig() dnscapture.PacketProcessorConfig {
	return c.resources().PacketProcessorConfig()
}

// The dedicated parser/capture ports remain authoritative. An inherited shared
// analysis-port request must agree rather than being silently overwritten.
func validateHunterDNSAnalysisPorts(v *viper.Viper, flags *pflag.FlagSet, dedicated []uint16) error {
	return (hunterconfig.DNSResources{Ports: dedicated}).ValidateAnalysisPorts(v, flags)
}
