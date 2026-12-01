//go:build hunter || all

package hunt

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	// DNS-specific flags for hunter mode
	hunterDNSPorts                             string
	hunterDNSUDPOnly                           bool
	hunterDNSDetectTunneling                   bool
	hunterDNSBufferBytes, hunterDNSMaxSessions int
)

var dnsHuntCmd = &cobra.Command{
	Use:   "dns",
	Short: "Run as DNS hunter with query filtering",
	Long: `Run lippycat in DNS hunter mode with packet forwarding.

DNS hunter mode captures DNS queries and responses and forwards
them to the processor for analysis and correlation.

Features:
- DNS query/response capture
- Port filtering (default: 53)
- UDP-only mode option
- Efficient forwarding to processor

Note: Domain filtering is managed by the processor and pushed to hunters.

Example:
  lc hunt dns --processor processor:55555
  lc hunt dns --processor 192.168.1.100:55555 --interface eth0
  lc hunt dns --processor processor:55555 --dns-port 53,5353`,
	RunE: runDNSHunt,
}

func init() {
	HuntCmd.AddCommand(dnsHuntCmd)
	flags := dnsHuntCmd.Flags()
	hunterDNSConfigFlags = flags

	// DNS-specific flags (BPF-level filtering only)
	// Note: Application-level domain filtering is managed by the processor and pushed to hunters
	ports, udpOnly := hunterconfig.DNSPortsSetting, hunterconfig.DNSUDPOnlySetting
	flags.StringVar(&hunterDNSPorts, ports.Flag, ports.Default, "DNS port(s) to capture, comma-separated (default: 53)")
	cmdutil.RegisterBoolFlag(flags, &hunterDNSUDPOnly, udpOnly, "", "Capture UDP DNS only (ignore TCP DNS)")
	cmdutil.RegisterBoolFlag(flags, &hunterDNSDetectTunneling, hunterDNSTunnelingSetting, "", "Enable DNS tunneling detection at edge")

	for _, item := range []struct {
		setting cmdutil.CountSetting
		target  *int
		usage   string
	}{
		{hunterconfig.DNSBufferBytesSetting, &hunterDNSBufferBytes, "Aggregate logical DNS framing, provenance and retained-original bytes"},
		{hunterconfig.DNSMaxSessionsSetting, &hunterDNSMaxSessions, "Maximum DNS TCP sessions across capture sources"},
	} {
		cmdutil.RegisterCountFlag(flags, item.target, item.setting, "", item.usage)
		_ = viper.BindPFlag(item.setting.Key, flags.Lookup(item.setting.Flag))
	}

	// Bind to viper
	_ = viper.BindPFlag(ports.Key, flags.Lookup(ports.Flag))
	_ = viper.BindPFlag(udpOnly.Key, flags.Lookup(udpOnly.Flag))
	_ = viper.BindPFlag(hunterDNSTunnelingSetting.Key, flags.Lookup(hunterDNSTunnelingSetting.Flag))
}

func runDNSHunt(cmd *cobra.Command, args []string) error {
	if err := validateHunterDNSMode(viper.GetViper(), cmd.Flags()); err != nil {
		return err
	}
	logger.Info("Starting lippycat in DNS hunter mode")

	_, securityErr := cmdutil.ResolveSecurityTransport(viper.GetViper(), eventPolicyFlags, "hunter", false)
	if securityErr != nil {
		return securityErr
	}

	// Resolve protocol settings before building the owned runtime candidate.
	effective, err := resolveHunterDNSConfig(viper.GetViper(), cmd.Flags())
	if err != nil {
		return err
	}

	common, err := resolveHunterCommonConfig(viper.GetViper(), eventPolicyFlags)
	if err != nil {
		return err
	}
	baseBPFFilter := common.BPFFilter
	filterConfig := dns.FilterConfig{
		Ports:      effective.Ports,
		UDPOnly:    effective.UDPOnly,
		BaseFilter: baseBPFFilter,
	}
	effectiveBPFFilter := dns.NewFilterBuilder().Build(filterConfig)

	// Get configuration (reuse flags from parent command)
	config, err := buildHunterConfigChecked(protocolHunterConfigSpec("dns", effectiveBPFFilter), common)
	if err != nil {
		return err
	}

	booleans, err := resolveHunterBooleans(viper.GetViper(), cmd.Flags())
	if err != nil {
		return err
	}
	effective.apply(&config, booleans.dnsNoticesProvided)
	effective.applyForwardingConfig(&config)
	if err := config.EventAnalysis.Validate(); err != nil {
		return err
	}

	logger.Info("DNS BPF filter configured",
		"udp_only", effective.UDPOnly,
		"ports", effective.Ports,
		"detect_tunneling", config.EventAnalysis.EffectiveDNS().DetectTunneling,
		"effective_filter", effectiveBPFFilter)

	// Validate TLS configuration: CA file required when TLS is enabled
	if config.TLSEnabled && config.TLSCAFile == "" && !config.TLSSkipVerify {
		return fmt.Errorf("TLS enabled but no CA certificate provided\n\n" +
			"For TLS connections, provide a CA certificate: --tls-ca=/path/to/ca.crt\n" +
			"Or skip verification (INSECURE - testing only): --tls-skip-verify\n" +
			"Or disable TLS entirely (NOT RECOMMENDED): --insecure")
	}

	// Display security banner
	if !config.TLSEnabled {
		logger.Warn("═══════════════════════════════════════════════════════════")
		logger.Warn("  SECURITY WARNING: TLS ENCRYPTION DISABLED")
		logger.Warn("  Packet data will be transmitted in CLEARTEXT")
		logger.Warn("  This mode should ONLY be used in trusted networks")
		logger.Warn("═══════════════════════════════════════════════════════════")
	} else {
		logger.Info("═══════════════════════════════════════════════════════════")
		logger.Info("  Security: TLS ENABLED ✓")
		logger.Info("  All traffic to processor will be encrypted")
		logger.Info("═══════════════════════════════════════════════════════════")
	}

	// Validate configuration
	if len(config.Processors) == 0 {
		return fmt.Errorf("processor address is required (use --processor or --processors)")
	}

	logger.Info("DNS Hunter configuration",
		"hunter_id", config.HunterID,
		"processor", config.ProcessorAddr,
		"interfaces", config.Interfaces,
		"dns_ports", effective.Ports,
		"udp_only", effective.UDPOnly)

	// Domain filtering is managed by the processor and pushed to hunters via gRPC.
	hooks := hunterRuntimeHooks{}
	if config.ForwardMode != "events" {
		native := effective.packetProcessorConfig()
		if correlation := config.EventAnalysis.EffectiveDNS().QueryCorrelation; correlation != nil {
			resolved, err := dns.NormalizeCorrelationConfig(*correlation)
			if err != nil {
				return err
			}
			native.Correlation, native.MaxAge = &resolved, resolved.MaxAge
		}
		hooks.capturePass = hunterDNSProtocolPassFactory(native)
	}
	return runCatalogHunterRuntime(config, "dns", hooks)
}
