package hunterconfig

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	DNSPortsSetting       = cmdutil.StringSetting{Key: "hunter.dns.ports", Flag: "dns-port", Environment: "LIPPYCAT_HUNTER_DNS_PORTS", EnvironmentPrefix: "LIPPYCAT", Default: "53"}
	DNSUDPOnlySetting     = cmdutil.BoolSetting{Key: "hunter.dns.udp_only", Flag: "udp-only", Environment: "LIPPYCAT_HUNTER_DNS_UDP_ONLY", EnvironmentPrefix: "LIPPYCAT"}
	DNSBufferBytesSetting = cmdutil.CountSetting{Key: "hunter.dns.buffer_bytes", Flag: "dns-buffer-bytes", Environment: "LIPPYCAT_HUNTER_DNS_BUFFER_BYTES", EnvironmentPrefix: "LIPPYCAT", Default: 64 << 20}
	DNSMaxSessionsSetting = cmdutil.CountSetting{Key: "hunter.dns.max_sessions", Flag: "dns-max-sessions", Environment: "LIPPYCAT_HUNTER_DNS_MAX_SESSIONS", EnvironmentPrefix: "LIPPYCAT", Default: 100000}
)

// DNSResources holds the capture and retention settings of the dedicated DNS hunter.
type DNSResources struct {
	Ports                    []uint16
	UDPOnly                  bool
	BufferBytes, MaxSessions int
	Sources                  map[string]cmdutil.SettingSource
}

// ResolveDNSResources selects strict public DNS settings without consulting
// DNS notices, correlation policy or forwarding mode.
func ResolveDNSResources(v *viper.Viper, flags *pflag.FlagSet) (DNSResources, error) {
	r := DNSResources{Sources: make(map[string]cmdutil.SettingSource, 4)}
	text, source, err := DNSPortsSetting.ResolveWithSource(v, flags)
	if err != nil {
		return DNSResources{}, err
	}
	r.Ports, err = parseDNSPorts(text)
	if err != nil {
		return DNSResources{}, err
	}
	r.Sources[DNSPortsSetting.Key] = source
	r.UDPOnly, r.Sources[DNSUDPOnlySetting.Key], err = DNSUDPOnlySetting.ResolveWithSource(v, flags)
	if err != nil {
		return DNSResources{}, err
	}
	for _, field := range []struct {
		setting cmdutil.CountSetting
		target  *int
	}{
		{DNSBufferBytesSetting, &r.BufferBytes},
		{DNSMaxSessionsSetting, &r.MaxSessions},
	} {
		value, source, err := field.setting.ResolveWithSource(v, flags)
		if err != nil {
			return DNSResources{}, err
		}
		if value <= 0 {
			return DNSResources{}, fmt.Errorf("%s must be positive", field.setting.Key)
		}
		*field.target, r.Sources[field.setting.Key] = value, source
	}
	return r, nil
}

func parseDNSPorts(text string) ([]uint16, error) {
	invalid := func() ([]uint16, error) {
		return nil, fmt.Errorf("%s must contain distinct decimal ports from 1 through 65535", DNSPortsSetting.Key)
	}
	count := strings.Count(text, ",") + 1
	if count > 65535 {
		return invalid()
	}
	ports := make([]uint16, 0, count)
	seen := make(map[uint16]bool, count)
	for {
		part, rest, more := strings.Cut(text, ",")
		port := parseDNSPort(strings.TrimSpace(part))
		if port == 0 || seen[port] {
			return invalid()
		}
		ports = append(ports, port)
		seen[port] = true
		if !more {
			return ports, nil
		}
		text = rest
	}
}

func parseDNSPort(text string) uint16 {
	if strings.ContainsFunc(text, func(r rune) bool { return r < '0' || r > '9' }) {
		return 0
	}
	port, err := strconv.ParseUint(text, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(port)
}

// ValidateAnalysisPorts requires an explicit shared analysis port list to
// match the dedicated capture ports as a set.
func (r DNSResources) ValidateAnalysisPorts(v *viper.Viper, flags *pflag.FlagSet) error {
	setting := cmdutil.StringListSetting{
		Key: "events.dns.ports", Flag: "dns-analysis-ports", Environment: "LIPPYCAT_EVENTS_DNS_PORTS", EnvironmentPrefix: "LIPPYCAT",
	}
	explicit := cmdutil.SourceSetting{Key: setting.Key, Flag: setting.Flag, Environment: setting.Environment, EnvironmentPrefix: setting.EnvironmentPrefix}
	if !explicit.IsExplicit(v, flags) {
		return nil
	}
	invalid := func() error {
		return fmt.Errorf("%s must be a nonempty string list of decimal ports from 1 through 65535", setting.Key)
	}
	values, err := setting.Resolve(v, flags)
	if err != nil || len(values) == 0 {
		return invalid()
	}
	selected := make([]uint16, len(values))
	for i, value := range values {
		selected[i] = parseDNSPort(value)
		if selected[i] == 0 {
			return invalid()
		}
	}
	dedicated := slices.Clone(r.Ports)
	slices.Sort(dedicated)
	slices.Sort(selected)
	if !slices.Equal(slices.Compact(dedicated), slices.Compact(selected)) {
		return fmt.Errorf("%s conflicts with %s", setting.Key, DNSPortsSetting.Key)
	}
	return nil
}

// PacketProcessorConfig constructs the native packet retention profile with
// owned ports. Its caller may apply a capture clock or correlation policy.
func (r DNSResources) PacketProcessorConfig() dns.PacketProcessorConfig {
	return dns.PacketProcessorConfig{
		Ports: slices.Clone(r.Ports), UDPOnly: r.UDPOnly, MaxBytes: uint64(r.BufferBytes),
		MaxSessions: r.MaxSessions, MaxAge: dns.DefaultCorrelationConfig().MaxAge,
	}
}

// ValidateForForwarding checks the appropriate runtime retention limit for
// these resolved resources and the dedicated DNS event fallback constraint.
func (r DNSResources) ValidateForForwarding(v *viper.Viper, flags *pflag.FlagSet, mode string) error {
	if !strings.EqualFold(mode, "events") {
		return r.PacketProcessorConfig().Validate()
	}
	fallback, err := EventFallbackSetting.Resolve(v, flags)
	if err != nil {
		return err
	}
	if fallback {
		return fmt.Errorf("DNS event selection does not support packet fallback")
	}
	config := eventanalysis.DNSConfig{UDPOnly: r.UDPOnly, MaxRetainedBytes: uint64(r.BufferBytes)}
	return config.Validate()
}
