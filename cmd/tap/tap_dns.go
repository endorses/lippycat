//go:build tap || all

package tap

import (
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/auth"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	// DNS-specific flags
	dnsTapPorts           string
	dnsTapUDPOnly         bool
	dnsTapDomainPattern   string
	dnsTapDomainsFile     string
	dnsTapDetectTunneling bool
	// DNS tunneling detection command hook flags
	dnsTunnelingCommand   string
	dnsTunnelingThreshold float64
	dnsTunnelingDebounce  string
)

var dnsTapCmd = &cobra.Command{
	Use:   "dns",
	Short: "Standalone DNS capture with full processor capabilities",
	Long: `Run lippycat in standalone DNS tap mode.

DNS tap mode combines local DNS-optimized capture with full processor capabilities:
- Captures and analyzes DNS queries and responses from local interfaces
- Provides auto-rotating PCAP writing
- Serves TUI connections for monitoring
- Supports upstream forwarding in hierarchical mode
- DNS tunneling detection

This is ideal for single-machine DNS capture where you want:
- Real-time DNS monitoring via TUI
- Auto-rotating PCAP files for continuous capture
- DNS tunneling detection

Example:
  lc tap dns --interface eth0 --insecure
  lc tap dns -i eth0 --auto-rotate-pcap --auto-rotate-pcap-dir /var/dns/pcaps
  lc tap dns -i eth0 --dns-port 53,5353 --udp-only`,
	RunE: runDNSTap,
}

func init() {
	TapCmd.AddCommand(dnsTapCmd)

	// DNS-specific flags
	dnsTapCmd.Flags().StringVar(&dnsTapPorts, "dns-port", "53", "DNS port(s) to capture, comma-separated (default: 53)")
	dnsTapCmd.Flags().BoolVar(&dnsTapUDPOnly, "udp-only", false, "Capture UDP DNS only (ignore TCP DNS)")
	dnsTapCmd.Flags().StringVar(&dnsTapDomainPattern, "domain", "", "Filter by domain pattern (glob-style, e.g., '*.example.com')")
	dnsTapCmd.Flags().StringVar(&dnsTapDomainsFile, "domains-file", "", "Load domain patterns from file (one per line, # for comments)")
	dnsTapCmd.Flags().BoolVar(&dnsTapDetectTunneling, "detect-tunneling", true, "Enable DNS tunneling detection")
	cmdutil.WrapBoolFlag(dnsTapCmd.Flags().Lookup("udp-only"), tapDNSUDPOnlySetting)
	cmdutil.WrapBoolFlag(dnsTapCmd.Flags().Lookup("detect-tunneling"), tapDNSTunnelingSetting)

	// DNS tunneling detection command hook
	dnsTapCmd.Flags().StringVar(&dnsTunnelingCommand, "tunneling-command", "", "Command to execute when DNS tunneling detected (supports %domain%, %score%, %entropy%, %queries%, %srcips%, %hunter%, %timestamp%)")
	dnsTapCmd.Flags().Float64Var(&dnsTunnelingThreshold, "tunneling-threshold", 0.7, "DNS tunneling score threshold for triggering command (0.0-1.0)")
	dnsTapCmd.Flags().StringVar(&dnsTunnelingDebounce, "tunneling-debounce", "5m", "Minimum time between alerts per domain (e.g., 5m, 30s)")

	// Bind DNS-specific flags to viper
	_ = viper.BindPFlag("tap.dns.ports", dnsTapCmd.Flags().Lookup("dns-port"))
	_ = viper.BindPFlag("tap.dns.udp_only", dnsTapCmd.Flags().Lookup("udp-only"))
	_ = viper.BindPFlag("tap.dns.domain_pattern", dnsTapCmd.Flags().Lookup("domain"))
	_ = viper.BindPFlag("tap.dns.domains_file", dnsTapCmd.Flags().Lookup("domains-file"))
	_ = viper.BindPFlag("dns.detect_tunneling", dnsTapCmd.Flags().Lookup("detect-tunneling"))
	// DNS tunneling detection viper bindings
	_ = viper.BindPFlag("processor.tunneling_command", dnsTapCmd.Flags().Lookup("tunneling-command"))
	_ = viper.BindPFlag("processor.tunneling_threshold", dnsTapCmd.Flags().Lookup("tunneling-threshold"))
	_ = viper.BindPFlag("processor.tunneling_debounce", dnsTapCmd.Flags().Lookup("tunneling-debounce"))
}

func runDNSTap(cmd *cobra.Command, args []string) error {
	effective, err := tapDNSCommandConfig(cmd)
	if err != nil {
		return err
	}
	logger.Info("Starting lippycat in standalone DNS tap mode")

	security, securityErr := cmdutil.ResolveSecurityTransport(viper.GetViper(), filterStoreFlags, "tap", true)
	if securityErr != nil {
		return securityErr
	}

	// Build DNS filter
	filterBuilder := dns.NewFilterBuilder()

	baseBPFFilter := cmdutil.GetStringConfig("tap.bpf_filter", bpfFilter)
	filterConfig := dns.FilterConfig{
		Ports:      effective.Ports,
		UDPOnly:    effective.UDPOnly,
		BaseFilter: baseBPFFilter,
	}
	effectiveBPFFilter := filterBuilder.Build(filterConfig)

	logger.Info("DNS BPF filter configured",
		"udp_only", effective.UDPOnly,
		"ports", effective.Ports,
		"domain_pattern", effective.DomainPattern,
		"domains_file", effective.DomainsFile,
		"detect_tunneling", effective.DetectTunneling,
		"effective_filter", effectiveBPFFilter)

	// Build auto-rotate PCAP config - default for DNS mode
	var autoRotateConfig *processor.AutoRotateConfig
	effectiveAutoRotate := cmdutil.GetBoolConfig("tap.auto_rotate_pcap.enabled", autoRotatePcapEnabled)
	if !cmd.Flags().Changed("auto-rotate-pcap") && !viper.IsSet("tap.auto_rotate_pcap.enabled") {
		// DNS mode should default to auto-rotate PCAP enabled
		effectiveAutoRotate = true
	}

	if effectiveAutoRotate {
		idleTimeoutStr := cmdutil.GetStringConfig("tap.auto_rotate_pcap.idle_timeout", autoRotatePcapIdleTimeout)
		idleTimeout, err := time.ParseDuration(idleTimeoutStr)
		if err != nil {
			idleTimeout = 5 * time.Minute
		}

		maxSizeStr := cmdutil.GetStringConfig("tap.auto_rotate_pcap.max_size", autoRotatePcapMaxSize)
		maxSize, err := cmdutil.ParseSizeString(maxSizeStr)
		if err != nil {
			maxSize = 100 * 1024 * 1024 // 100MB default
		}

		autoRotateConfig = &processor.AutoRotateConfig{
			Enabled:      true,
			OutputDir:    cmdutil.GetStringConfig("tap.auto_rotate_pcap.output_dir", autoRotatePcapDir),
			FilePattern:  cmdutil.GetStringConfig("tap.auto_rotate_pcap.file_pattern", autoRotatePcapPattern),
			MaxIdleTime:  idleTimeout,
			MaxFileSize:  maxSize,
			MaxDuration:  1 * time.Hour,
			MinDuration:  10 * time.Second,
			BufferSize:   4096,
			SyncInterval: 5 * time.Second,
		}
	}

	// Build auth config if enabled
	var authConfig *auth.Config
	if cmdutil.GetBoolConfig("security.api_keys.enabled", apiKeyAuthEnabled) {
		var apiKeys []auth.APIKey
		if err := viper.UnmarshalKey("security.api_keys.keys", &apiKeys); err != nil {
			return fmt.Errorf("failed to load API keys from config: %w", err)
		}

		if len(apiKeys) == 0 {
			return fmt.Errorf("API key authentication enabled but no keys configured")
		}

		authConfig = &auth.Config{
			Enabled: true,
			APIKeys: apiKeys,
		}
	}

	// Set default tap ID
	effectiveTapID, err := tapMediaRuleProcessorID(cmd)
	if err != nil {
		return err
	}

	// Build command executor config if tunneling command is configured
	var commandExecutorConfig *processor.CommandExecutorConfig
	tunnelingCmd := cmdutil.GetStringConfig("processor.tunneling_command", dnsTunnelingCommand)
	if tunnelingCmd != "" {
		commandExecutorConfig = &processor.CommandExecutorConfig{
			TunnelingCommand: tunnelingCmd,
			Timeout:          30 * time.Second,
			Concurrency:      10,
		}
	}

	// Parse tunneling debounce duration
	var tunnelingDebounceDuration time.Duration
	tunnelingDebounceStr := cmdutil.GetStringConfig("processor.tunneling_debounce", dnsTunnelingDebounce)
	if tunnelingDebounceStr != "" {
		var err error
		tunnelingDebounceDuration, err = time.ParseDuration(tunnelingDebounceStr)
		if err != nil {
			return fmt.Errorf("invalid tunneling-debounce: %w", err)
		}
	}

	// Build processor configuration
	eventQueue, structuredLogs := structuredLoggingConfig()
	config := processor.Config{
		EventQueueSize:            eventQueue,
		LogConfig:                 structuredLogs,
		ListenAddr:                cmdutil.GetStringConfig("tap.listen_addr", listenAddr),
		ProcessorID:               effectiveTapID,
		RelayOrigins:              viper.GetStringMapStringSlice("tap.relay_origins"),
		UpstreamAddr:              cmdutil.GetStringConfig("tap.processor_addr", processorAddr),
		MaxHunters:                cmdutil.GetIntConfig("tap.max_hunters", maxHunters),
		MaxSubscribers:            cmdutil.GetIntConfig("tap.max_subscribers", maxSubscribers),
		EventAllowSensitiveFields: cmdutil.GetBoolConfig("tap.events.allow_sensitive_fields", eventAllowSensitiveFields),
		EventAllowFileMetadata:    cmdutil.GetBoolConfig("tap.events.allow_file_metadata", eventAllowFileMetadata),
		WriteFile:                 cmdutil.GetStringConfig("tap.write_file", writeFile),
		DisplayStats:              true,
		AutoRotateConfig:          autoRotateConfig,
		CommandExecutorConfig:     commandExecutorConfig,
		TunnelingThreshold:        cmdutil.GetFloat64Config("processor.tunneling_threshold", dnsTunnelingThreshold),
		TunnelingDebounce:         tunnelingDebounceDuration,
		EnableDetection:           true, // Enable protocol detection for DNS
		TLSEnabled:                !security.Insecure,
		TLSCertFile:               cmdutil.GetStringConfig("tap.tls.cert_file", tlsCertFile),
		TLSKeyFile:                cmdutil.GetStringConfig("tap.tls.key_file", tlsKeyFile),
		TLSCAFile:                 cmdutil.GetStringConfig("tap.tls.ca_file", tlsCAFile),
		TLSClientAuth:             security.ClientAuth,
		AuthConfig:                authConfig,
		VirtualInterface:          cmdutil.GetBoolConfig("tap.virtual_interface", virtualInterface),
		VirtualInterfaceName:      cmdutil.GetStringConfig("tap.vif_name", virtualInterfaceName),
		VirtualInterfaceType:      cmdutil.GetStringConfig("tap.vif_type", vifType),
		VifBufferSize:             cmdutil.GetIntConfig("tap.vif_buffer_size", vifBufferSize),
		VifNetNS:                  cmdutil.GetStringConfig("tap.vif_netns", vifNetNS),
		VifDropPrivilegesUser:     cmdutil.GetStringConfig("tap.vif_drop_privileges", vifDropPrivileges),
	}

	if err := applyTapUpstreamConfig(cmd, &config); err != nil {
		return err
	}

	// Apply LI configuration (only available in -tags li builds)
	if liConfig := GetLIConfig(); liConfig != nil {
		config.LIEnabled = liConfig.Enabled
		config.LIX1ListenAddr = liConfig.X1ListenAddr
		config.LIX1TLSCertFile = liConfig.X1TLSCertFile
		config.LIX1TLSKeyFile = liConfig.X1TLSKeyFile
		config.LIX1TLSCAFile = liConfig.X1TLSCAFile
		config.LIADMFEndpoint = liConfig.ADMFEndpoint
		config.LIADMFTLSCertFile = liConfig.ADMFTLSCertFile
		config.LIADMFTLSKeyFile = liConfig.ADMFTLSKeyFile
		config.LIADMFTLSCAFile = liConfig.ADMFTLSCAFile
		config.LIADMFKeepalive = liConfig.ADMFKeepalive
		config.LIDeliveryTLSCertFile = liConfig.DeliveryTLSCertFile
		config.LIDeliveryTLSKeyFile = liConfig.DeliveryTLSKeyFile
		config.LIDeliveryTLSCAFile = liConfig.DeliveryTLSCAFile
		config.LIDeliveryTLSPinnedCert = liConfig.DeliveryTLSPinnedCert
		applyLIDeliveryConfig(&config, liConfig)
		config.LIADMFSyncOnStartup = liConfig.ADMFSyncOnStartup
		config.LIADMFSyncTimeout = liConfig.ADMFSyncTimeout
		config.LIADMFReconcileInterval = liConfig.ADMFReconcileInterval
		config.LIADMFCompleteTaskContract = liConfig.ADMFCompleteTaskContract
	}

	// Security check: TLS is enabled by default, require cert/key when enabled
	if config.TLSEnabled && (config.TLSCertFile == "" || config.TLSKeyFile == "") {
		return fmt.Errorf("TLS is enabled by default but certificate/key not provided\n\n" +
			"For security, lippycat requires TLS encryption for production deployments.\n" +
			"To enable TLS, use: --tls-cert=/path/to/server.crt --tls-key=/path/to/server.key\n" +
			"To explicitly allow insecure connections (NOT RECOMMENDED), use: --insecure")
	}

	// Display security banner
	if !config.TLSEnabled {
		logger.Warn("═══════════════════════════════════════════════════════════")
		logger.Warn("  SECURITY WARNING: TLS ENCRYPTION DISABLED")
		logger.Warn("  Management interface will accept UNENCRYPTED connections")
		logger.Warn("═══════════════════════════════════════════════════════════")
	} else {
		authMode := "Server TLS"
		if config.TLSClientAuth {
			authMode = "Mutual TLS (client certs required)"
		}
		logger.Info("Security: TLS ENABLED, Mode: " + authMode)
	}

	config.EventAnalysis = effective.Analysis
	config.NativeTCPDNSCompletions = !effective.UDPOnly
	runtime, err := newTapRuntime(config, effectiveBPFFilter, protocolcatalog.MustLookup("dns"), tapRuntimeHooks{
		EventTransport:         tapPreparedEventTransport(cmd),
		PacketDedup:            tapPreparedPacketDedup(cmd),
		MediaRuleConfig:        tapPreparedMediaRuleConfig(cmd),
		ApplicationIPSelectors: true,
	})
	if err != nil {
		return err
	}
	if runtime.processor.UsesNativeTCPDNSCompletions() {
		effective.wantsTCPCompletion = runtime.processor.WantsNativeTCPDNSCompletions
		effective.publishTCPCompletion = runtime.processor.ObserveNativeTCPDNSCompletion
	}
	runtime.capturePass = tapDNSProtocolPassFactory(runtime.localSource, runtime.appFilter, effective)

	logger.Info("DNS Tap configuration",
		"tap_id", effectiveTapID,
		"mode", runtime.mode,
		"interfaces", runtime.sourceConfig.Interfaces,
		"bpf_filter", runtime.sourceConfig.BPFFilter,
		"dns_ports", effective.Ports,
		"udp_only", effective.UDPOnly,
		"domain_pattern", effective.DomainPattern,
		"auto_rotate_pcap", effectiveAutoRotate,
		"listen", config.ListenAddr)

	return runtime.run("DNS Tap node", config)
}
