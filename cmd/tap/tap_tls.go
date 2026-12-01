//go:build tap || all

package tap

import (
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/auth"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	// TLS-specific flags
	tlsTapPorts      string
	tlsTapSNIPattern string
	tlsTapSNIFile    string
)

var tlsTapCmd = &cobra.Command{
	Use:   "tls",
	Short: "Standalone TLS capture with full processor capabilities",
	Long: `Run lippycat in standalone TLS tap mode.

TLS tap mode combines local TLS-optimized capture with full processor capabilities:
- Captures and analyzes TLS handshakes from local interfaces
- JA3/JA3S/JA4 fingerprint calculation
- SNI extraction and filtering
- Provides auto-rotating PCAP writing
- Serves TUI connections for monitoring
- Supports upstream forwarding in hierarchical mode

This is ideal for single-machine TLS capture where you want:
- Real-time TLS monitoring via TUI
- Auto-rotating PCAP files for continuous capture
- Fingerprint-based analysis

Example:
  lc tap tls --interface eth0 --insecure
  lc tap tls -i eth0 --auto-rotate-pcap --auto-rotate-pcap-dir /var/tls/pcaps
  lc tap tls -i eth0 --tls-port 443,8443 --sni "*.example.com"`,
	RunE: runTLSTap,
}

func init() {
	TapCmd.AddCommand(tlsTapCmd)

	// TLS-specific flags
	tlsTapCmd.Flags().StringVar(&tlsTapPorts, "tls-port", "443", "TLS port(s) to capture, comma-separated (default: 443)")
	tlsTapCmd.Flags().StringVar(&tlsTapSNIPattern, "sni", "", "Filter by SNI pattern (glob-style, e.g., '*.example.com')")
	tlsTapCmd.Flags().StringVar(&tlsTapSNIFile, "sni-file", "", "Load SNI patterns from file (one per line)")

	// Bind TLS-specific flags to viper
	_ = viper.BindPFlag("tap.tls.ports", tlsTapCmd.Flags().Lookup("tls-port"))
	_ = viper.BindPFlag("tap.tls.sni_pattern", tlsTapCmd.Flags().Lookup("sni"))
	_ = viper.BindPFlag("tap.tls.sni_file", tlsTapCmd.Flags().Lookup("sni-file"))
}

func runTLSTap(cmd *cobra.Command, args []string) error {
	effective, err := tapTLSCommandConfig(cmd)
	if err != nil {
		return err
	}
	logger.Info("Starting lippycat in standalone TLS tap mode")

	security, securityErr := cmdutil.ResolveSecurityTransport(viper.GetViper(), filterStoreFlags, "tap", true)
	if securityErr != nil {
		return securityErr
	}

	// Build TLS filter
	filterBuilder := tls.NewFilterBuilder()

	baseBPFFilter := cmdutil.GetStringConfig("tap.bpf_filter", bpfFilter)
	filterConfig := tls.FilterConfig{
		Ports:      effective.Ports,
		BaseFilter: baseBPFFilter,
	}
	effectiveBPFFilter := filterBuilder.Build(filterConfig)

	logger.Info("TLS BPF filter configured",
		"ports", effective.Ports,
		"sni_pattern", effective.SNIPattern,
		"sni_file", effective.SNIFile,
		"effective_filter", effectiveBPFFilter)

	// Build auto-rotate PCAP config - default for TLS mode
	var autoRotateConfig *processor.AutoRotateConfig
	effectiveAutoRotate := cmdutil.GetBoolConfig("tap.auto_rotate_pcap.enabled", autoRotatePcapEnabled)
	if !cmd.Flags().Changed("auto-rotate-pcap") && !viper.IsSet("tap.auto_rotate_pcap.enabled") {
		// TLS mode should default to auto-rotate PCAP enabled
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

	// Build processor configuration
	eventQueue, structuredLogs := structuredLoggingConfig()
	config := processor.Config{
		TLSAnalysis:               &eventanalysis.TLSConfig{Ports: effective.Native.Ports},
		NativeTLSClientHellos:     tls.NewContentFilter(effective.Selectors).SelectsOnlySNI(),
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
		EnableDetection:           true, // Enable protocol detection for TLS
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

	runtime, err := newTapRuntime(config, effectiveBPFFilter, protocolcatalog.MustLookup("tls"), tapRuntimeHooks{
		EventTransport:         tapPreparedEventTransport(cmd),
		PacketDedup:            tapPreparedPacketDedup(cmd),
		MediaRuleConfig:        tapPreparedMediaRuleConfig(cmd),
		ApplicationIPSelectors: true,
	})
	if err != nil {
		return err
	}
	if runtime.processor.UsesNativeTLSClientHellos() {
		effective.publishClientHello = runtime.processor.ObserveNativeTLSClientHello
	}
	runtime.capturePass = tapTLSProtocolPassFactory(runtime.localSource, runtime.appFilter, effective)

	logger.Info("TLS Tap configuration",
		"tap_id", effectiveTapID,
		"mode", runtime.mode,
		"interfaces", runtime.sourceConfig.Interfaces,
		"bpf_filter", runtime.sourceConfig.BPFFilter,
		"tls_ports", effective.Ports,
		"sni_pattern", effective.SNIPattern,
		"auto_rotate_pcap", effectiveAutoRotate,
		"listen", config.ListenAddr)

	return runtime.run("TLS Tap node", config)
}
