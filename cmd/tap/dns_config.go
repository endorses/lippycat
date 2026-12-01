//go:build tap || all

package tap

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	tapDNSPortsSetting         = cmdutil.StringSetting{Key: "tap.dns.ports", Flag: "dns-port", Environment: "LIPPYCAT_TAP_DNS_PORTS", Default: "53"}
	tapDNSDomainSetting        = cmdutil.StringSetting{Key: "tap.dns.domain_pattern", Flag: "domain", Environment: "LIPPYCAT_TAP_DNS_DOMAIN_PATTERN"}
	tapDNSDomainsFileSetting   = cmdutil.StringSetting{Key: "tap.dns.domains_file", Flag: "domains-file", Environment: "LIPPYCAT_TAP_DNS_DOMAINS_FILE"}
	tapDNSUDPOnlySetting       = cmdutil.BoolSetting{Key: "tap.dns.udp_only", Flag: "udp-only", Environment: "LIPPYCAT_TAP_DNS_UDP_ONLY"}
	tapDNSTunnelingSetting     = cmdutil.BoolSetting{Key: "dns.detect_tunneling", Flag: "detect-tunneling", Environment: "LIPPYCAT_DNS_DETECT_TUNNELING", Default: true}
	tapDNSNoticesSetting       = cmdutil.BoolSetting{Key: "events.dns.notices", Flag: "dns-notices", Environment: "LIPPYCAT_EVENTS_DNS_NOTICES"}
	tapDNSAnalysisPortsSetting = cmdutil.StringListSetting{Key: "events.dns.ports", Flag: "dns-analysis-ports", Environment: "LIPPYCAT_EVENTS_DNS_PORTS"}
)

type tapDNSConfig struct {
	Ports                      []uint16
	UDPOnly, DetectTunneling   bool
	DomainPattern, DomainsFile string
	Domains                    []string
	Native                     dns.PacketProcessorConfig
	Analysis                   *eventconfig.Config
	wantsTCPCompletion         func() bool
	publishTCPCompletion       tapDNSTCPCompletion
}
type tapDNSConfigKey struct{}

func prepareTapDNSCommand(cmd *cobra.Command) error {
	c, err := resolveTapDNSConfig(viper.GetViper(), cmd.Flags())
	if err != nil {
		return err
	}
	c, err = c.loadSelectors()
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapDNSConfigKey{}, c))
	return nil
}
func tapDNSCommandConfig(cmd *cobra.Command) (tapDNSConfig, error) {
	if ctx := cmd.Context(); ctx != nil {
		if c, ok := ctx.Value(tapDNSConfigKey{}).(tapDNSConfig); ok {
			return c, nil
		}
	}
	c, err := resolveTapDNSConfig(viper.GetViper(), cmd.Flags())
	if err != nil {
		return c, err
	}
	return c.loadSelectors()
}

func resolveTapDNSConfig(v *viper.Viper, flags *pflag.FlagSet) (tapDNSConfig, error) {
	var c tapDNSConfig
	text, err := tapDNSPortsSetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	c.Ports, err = parseTapDNSPorts(text)
	if err != nil {
		return c, err
	}
	c.UDPOnly, err = tapDNSUDPOnlySetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	c.DetectTunneling, err = tapDNSTunnelingSetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	c.DomainPattern, err = tapDNSDomainSetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	c.DomainsFile, err = tapDNSDomainsFileSetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	if c.DomainPattern != "" {
		c.Domains = []string{c.DomainPattern}
	}
	if err := validateTapDNSDomains(c.Domains); err != nil {
		return tapDNSConfig{}, err
	}
	retention, err := eventconfig.ResolveReassembly(v)
	if err != nil {
		return c, err
	}
	c.Native = dns.PacketProcessorConfig{MaxBytes: retention.MaxRetainedBytes, MaxSessions: eventanalysis.DefaultMaxConnections, Ports: slices.Clone(c.Ports), UDPOnly: c.UDPOnly, MaxAge: dns.DefaultCorrelationConfig().MaxAge}
	analysis := eventconfig.FromViper(v)
	policy := analysis.EffectiveDNS()
	if provided, err := tapDNSAnalysisPortsProvided(v, flags); err != nil {
		return c, err
	} else if provided {
		values, err := tapDNSAnalysisPortsSetting.Resolve(v, flags)
		if err != nil {
			return c, err
		}
		ports, err := parseTapDNSPorts(strings.Join(values, ","))
		if err != nil {
			return c, fmt.Errorf("events.dns.ports must be a nonempty string list of distinct decimal ports from 1 through 65535")
		}
		if !sameTapDNSPorts(ports, c.Ports) {
			return c, fmt.Errorf("events.dns.ports conflicts with tap.dns.ports")
		}
	}
	policy.Ports = slices.Clone(c.Ports)
	notices, selected, err := tapDNSNoticesSetting.ResolveWithSource(v, flags)
	if err != nil {
		return c, err
	}
	policy.DetectTunneling = c.DetectTunneling
	if selected != cmdutil.SourceDefault {
		policy.DetectTunneling = notices
	}
	analysis.DNS = &policy
	c.Analysis, err = eventconfig.Resolve(analysis)
	if err != nil {
		return c, err
	}
	if policy.QueryCorrelation != nil {
		resolved, err := dns.NormalizeCorrelationConfig(*policy.QueryCorrelation)
		if err != nil {
			return c, err
		}
		c.Native.Correlation = &resolved
		c.Native.MaxAge = resolved.MaxAge
	}
	if err := c.Native.Validate(); err != nil {
		return c, err
	}
	return c, nil
}
func tapDNSAnalysisPortsProvided(v *viper.Viper, flags *pflag.FlagSet) (bool, error) {
	if flags != nil && flags.Lookup(tapDNSAnalysisPortsSetting.Flag) != nil && flags.Changed(tapDNSAnalysisPortsSetting.Flag) {
		return true, nil
	}
	if _, found := os.LookupEnv(tapDNSAnalysisPortsSetting.Environment); found {
		return true, nil
	}
	_, present, err := cmdutil.SelectedNativeSetting(v, tapDNSAnalysisPortsSetting.Key)
	return present || v.IsSet(tapDNSAnalysisPortsSetting.Key), err
}
func sameTapDNSPorts(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	a = slices.Clone(a)
	b = slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}
func validateTapDNSDomains(patterns []string) error {
	for i, p := range patterns {
		if err := filtering.ValidateDomainPattern(p); err != nil {
			return fmt.Errorf("invalid tap DNS domain selector at index %d: %w", i, err)
		}
	}
	return nil
}
func (c tapDNSConfig) loadSelectors() (tapDNSConfig, error) {
	c.Ports = slices.Clone(c.Ports)
	c.Native.Ports = slices.Clone(c.Native.Ports)
	c.Domains = slices.Clone(c.Domains)
	if c.Native.Correlation != nil {
		owned := *c.Native.Correlation
		c.Native.Correlation = &owned
	}
	if c.DomainsFile != "" {
		patterns, err := dns.LoadDomainsFromFile(c.DomainsFile)
		if err != nil {
			return c, fmt.Errorf("load %s: %w", tapDNSDomainsFileSetting.Key, err)
		}
		if len(patterns) == 0 {
			return c, fmt.Errorf("%s must contain at least one domain selector", tapDNSDomainsFileSetting.Key)
		}
		c.Domains = append(c.Domains, patterns...)
	}
	if err := validateTapDNSDomains(c.Domains); err != nil {
		return c, err
	}
	return c, nil
}
func parseTapDNSPorts(text string) ([]uint16, error) {
	invalid := func() ([]uint16, error) {
		return nil, fmt.Errorf("%s must contain distinct decimal ports from 1 through 65535", tapDNSPortsSetting.Key)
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
