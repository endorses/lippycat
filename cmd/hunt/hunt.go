//go:build hunter || all

package hunt

import (
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/debugserver"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/sipretentionconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var HuntCmd = &cobra.Command{
	Use:   "hunt",
	Short: "Run as hunter node (edge packet capture)",
	Long: `Run lippycat in hunter mode.

Hunter nodes capture packets at the network edge and forward
matched packets to a central processor node via gRPC.

Hunters apply local filters to reduce bandwidth and only send
relevant packets upstream.

Example:
  lc hunt --processor processor.example.com:55555
  lc hunt --processors relay-a:55555,relay-b:55555
  lc hunt --processor 192.168.1.100:55555 --interface eth0
  lc hunt --processor processor:55555 --id edge-01`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) (runErr error) {
		defer func() {
			if runErr != nil {
				clearHunterSMS(cmd)
			}
		}()
		clearHunterMediaAdmission(cmd)
		clearHunterSMS(cmd)
		if cmd == tlsHuntCmd {
			storeHunterTLSStartup(cmd, nil)
		}
		if _, err := detector.ResolveLimits(viper.GetViper()); err != nil {
			return err
		}
		if err := capture.ValidateIPDefragConfig(); err != nil {
			return err
		}
		if cmd == voipHuntCmd {
			if _, err := sipretentionconfig.Read(viper.GetViper()); err != nil {
				return err
			}
		}
		if cmd == dnsHuntCmd {
			if err := validateHunterDNSMode(viper.GetViper(), cmd.Flags()); err != nil {
				return err
			}
		}
		if cmd == emailHuntCmd {
			if _, err := resolveHunterEmailConfig(viper.GetViper(), cmd.Flags()); err != nil {
				return err
			}
		}
		if cmd == httpHuntCmd {
			if err := validateHunterHTTPMode(viper.GetViper(), cmd.Flags()); err != nil {
				return err
			}
		}
		// Resolve and validate the common transport before the optional debug
		// listener or protocol admission setup can acquire resources.
		if _, err := cmdutil.ResolveSecurityTransport(viper.GetViper(), eventPolicyFlags, "hunter", false); err != nil {
			return err
		}
		common, err := resolveHunterCommonConfig(viper.GetViper(), hunterCommandFlags(cmd))
		if err != nil {
			return err
		}
		configSpec := genericHunterConfigSpec(common.BPFFilter)
		if cmd.Name() != "hunt" {
			configSpec = protocolHunterConfigSpec(cmd.Name(), common.BPFFilter)
		}
		if cmd == httpHuntCmd {
			configSpec.httpFlags = cmd.Flags()
		}
		var config hunter.Config
		var tlsStartup *hunterTLSStartup
		if cmd == tlsHuntCmd {
			tlsStartup, err = resolveHunterTLSStartup(cmd.Flags(), common)
			if err != nil {
				return err
			}
			config = tlsStartup.config
		} else {
			config, err = buildHunterConfigChecked(configSpec, common)
			if err != nil {
				return err
			}
		}
		if err := hunter.ValidateSecurityConfig(config); err != nil {
			return err
		}
		if config.TLSEnabled && config.TLSCAFile == "" && !config.TLSSkipVerify {
			return fmt.Errorf("TLS enabled but no CA certificate provided\n\n" +
				"For TLS connections, provide a CA certificate: --tls-ca=/path/to/ca.crt\n" +
				"Or skip verification (INSECURE - testing only): --tls-skip-verify\n" +
				"Or disable TLS entirely (NOT RECOMMENDED): --insecure")
		}
		if len(config.Processors) == 0 {
			return fmt.Errorf("processor address is required (use --processor or --processors)")
		}
		if err := hunter.ValidateMediaRuleConfig(config); err != nil {
			return err
		}
		if err := config.ValidateReliableHTTPKeylog(); err != nil {
			return err
		}
		if cmd.Name() == "voip" {
			if err := prepareHunterMediaAdmission(cmd); err != nil {
				return err
			}
		}
		if cmd == radiusHuntCmd {
			if err := prepareHunterRADIUSConfig(cmd); err != nil {
				return err
			}
		}
		booleans, err := resolveHunterBooleans(viper.GetViper(), eventPolicyFlags)
		if err != nil {
			return err
		}
		if cmd.Name() == "voip" {
			if err := prepareHunterSMS(cmd); err != nil {
				return err
			}
		}
		if err := debugserver.StartPprofFromConfig(common.DebugListen, booleans.value(debugAccessSetting)); err != nil {
			clearHunterRADIUSConfig(cmd)
			clearHunterMediaAdmission(cmd)
			clearHunterSMS(cmd)
			return err
		}
		if eventPolicyFlags != nil && eventPolicyFlags.Lookup("hunter-id") != nil && eventPolicyFlags.Changed("hunter-id") {
			logger.Warn("--hunter-id is deprecated, use --id instead")
		}
		if tlsStartup != nil {
			storeHunterTLSStartup(cmd, tlsStartup)
		}
		return nil
	},
	RunE: runHunt,
}

var (
	processorAddr      string
	hunterID           string // renamed from hunter-id, now --id
	hunterIDDeprecated string // deprecated, use hunterID
	interfaces         []string
	offlineFiles       []string
	bpfFilter          string
	snaplen            int
	pcapBufferSize     int
	bufferSize         int
	sipBufferSize      int
	batchSize          int
	batchTimeout       int
	batchQueueSize     int
	slowIntervalMS     int
	promiscuous        bool
	// Disk buffer flags (nuclear-proof resilience)
	diskBufferEnabled bool
	diskBufferDir     string
	diskBufferMaxSize int // MB
	// TLS flags (TLS is enabled by default unless --insecure is set)
	tlsCertFile     string
	tlsKeyFile      string
	tlsCAFile       string
	tlsSkipVerify   bool
	insecureAllowed bool
	// Filter policy
	noFilterPolicy string
	// Event forwarding is opt-in; packet forwarding remains the compatibility default.
	forwardMode                string
	eventFallbackToPackets     bool
	eventDeliveryProfile       string
	eventSpoolDir              string
	eventSpoolMaxBytes         uint64
	eventSpoolMaxAge           time.Duration
	eventSpoolExhaustionPolicy string

	// ESP-NULL decapsulation flags
	espNull      bool
	espHeuristic bool
	espICVSize   int
	// Debug/pprof flags
	debugListen           string
	debugAllowNonLoopback bool
)

func init() {
	cmdutil.InstallSecurityFlagErrors(HuntCmd)
	installHunterSpoolSizeFlagErrors(HuntCmd)
	installHunterSIPPriorityFlagErrors(HuntCmd)
	installHunterEventAnalysisFlagErrors(HuntCmd)
	installHunterShutdownFlagErrors(HuntCmd)
	_ = viper.BindEnv("hunter.tls.skip_verify", "LIPPYCAT_HUNTER_TLS_SKIP_VERIFY")
	_ = viper.BindEnv("hunter.insecure", "LIPPYCAT_HUNTER_INSECURE")
	eventPolicyFlags = HuntCmd.PersistentFlags()
	eventconfig.Register(eventPolicyFlags)
	if err := bindHunterEventAnalysisSettings(viper.GetViper(), eventPolicyFlags); err != nil {
		panic(err)
	}
	for _, setting := range []cmdutil.BoolSetting{dnsNoticesSetting, inventorySetting, sshSetting} {
		cmdutil.WrapBoolFlag(eventPolicyFlags.Lookup(setting.Flag), setting)
	}
	// Processor selectors (persistent so subcommands inherit them).
	HuntCmd.PersistentFlags().StringVarP(&processorAddr, "processor", "P", "", "Processor address (host:port)")
	if err := registerHunterFailoverFlags(viper.GetViper(), eventPolicyFlags); err != nil {
		panic(err)
	}

	// Hunter configuration (persistent for subcommands)
	// --id is the new flag, --hunter-id is deprecated
	HuntCmd.PersistentFlags().StringVarP(&hunterID, "id", "I", "", "Unique hunter identifier (default: hostname)")
	HuntCmd.PersistentFlags().StringVar(&hunterIDDeprecated, "hunter-id", "", "")
	HuntCmd.PersistentFlags().Lookup("hunter-id").Deprecated = "use --id instead"
	HuntCmd.PersistentFlags().Lookup("hunter-id").Hidden = true
	HuntCmd.PersistentFlags().Bool("replay-pace", false, "Pace offline replay by capture timestamp gaps (cancellable; requires --read-file)")
	hunterOfflineReaderSettings.RegisterFlags(HuntCmd.PersistentFlags())
	var replayCount uint64
	cmdutil.RegisterUint64CountFlag(HuntCmd.PersistentFlags(), &replayCount, hunterOfflinePassesSetting, "", "Total finite source-order file passes (positive integer; requires --read-file)")
	cmdutil.WrapBoolFlag(HuntCmd.PersistentFlags().Lookup("replay-pace"), hunterOfflinePaceSetting)
	HuntCmd.PersistentFlags().StringArrayVar(&offlineFiles, "read-file", nil, "Read capture files in argument order (repeatable). Packet replay requires verified mutual TLS")
	HuntCmd.PersistentFlags().StringSliceVarP(&interfaces, "interface", "i", []string{"any"}, "Network interfaces to capture (comma-separated)")
	HuntCmd.PersistentFlags().StringVarP(&bpfFilter, "filter", "f", "", "BPF filter expression")
	cmdutil.RegisterBoolFlag(HuntCmd.PersistentFlags(), &promiscuous, promiscSetting, "p", "Enable promiscuous mode")
	cmdutil.RegisterCountFlag(HuntCmd.PersistentFlags(), &snaplen, snaplenSetting, "", "Captured bytes per packet (1..1048576; unsupported requests fail)")
	cmdutil.RegisterCountFlag(HuntCmd.PersistentFlags(), &pcapBufferSize, pcapBufferSetting, "", "Kernel pcap buffer size in bytes (nonpositive = default 16MiB)")

	registerHunterShutdownFlags(HuntCmd.PersistentFlags())
	if err := bindHunterShutdownSettings(viper.GetViper(), HuntCmd.PersistentFlags()); err != nil {
		panic(err)
	}

	registerHunterSIPPriorityFlags(HuntCmd.PersistentFlags())
	if err := bindHunterSIPPrioritySettings(viper.GetViper(), HuntCmd.PersistentFlags()); err != nil {
		panic(err)
	}

	// Performance tuning (persistent for subcommands)
	var capturePayloadBytes uint64
	cmdutil.RegisterUint64CountFlag(HuntCmd.PersistentFlags(), &capturePayloadBytes, hunterCapturePayloadSetting, "", "Retained capture input bytes shared across all sources (positive decimal)")
	cmdutil.RegisterCountFlag(HuntCmd.PersistentFlags(), &bufferSize, bufferSetting, "b", "Packet buffer size")
	cmdutil.RegisterCountFlag(HuntCmd.PersistentFlags(), &sipBufferSize, sipSetting, "", "SIP priority buffer size (0 = match packet buffer size)")
	cmdutil.RegisterCountFlag(HuntCmd.PersistentFlags(), &batchSize, batchSetting, "", "Packets per batch sent to processor")
	cmdutil.RegisterCountFlag(HuntCmd.PersistentFlags(), &batchTimeout, batchTimeoutSetting, "", "Batch timeout in milliseconds")
	cmdutil.RegisterCountFlag(HuntCmd.PersistentFlags(), &batchQueueSize, batchQueueSetting, "", "Batch queue buffer size (0 = default: 1000)")
	cmdutil.RegisterCountFlag(HuntCmd.PersistentFlags(), &slowIntervalMS, slowIntervalSetting, "", "Minimum data admission spacing while SLOW, in milliseconds")

	// VoIP filtering with GPU acceleration (only registered in CUDA builds)
	RegisterGPUFlags(HuntCmd)

	// Disk overflow buffer (nuclear-proof resilience) - persistent for subcommands
	cmdutil.RegisterBoolFlag(HuntCmd.PersistentFlags(), &diskBufferEnabled, diskEnabledSetting, "", "Enable disk overflow buffer (for extended disconnections)")
	HuntCmd.PersistentFlags().StringVar(&diskBufferDir, "disk-buffer-dir", "/var/tmp/lippycat-buffer", "Directory for disk buffer files")
	cmdutil.RegisterCountFlag(HuntCmd.PersistentFlags(), &diskBufferMaxSize, diskBufferSetting, "", "Maximum disk buffer size in megabytes")

	// TLS configuration (security) - persistent for subcommands
	// TLS is enabled by default unless --insecure is explicitly set
	HuntCmd.PersistentFlags().StringVar(&tlsCertFile, "tls-cert", "", "Path to client TLS certificate (for mutual TLS)")
	HuntCmd.PersistentFlags().String("api-key", "", "Processor API key (prefer LIPPYCAT_HUNTER_API_KEY to avoid shell history)")
	HuntCmd.PersistentFlags().StringVar(&tlsKeyFile, "tls-key", "", "Path to client TLS key (for mutual TLS)")
	HuntCmd.PersistentFlags().StringVar(&tlsCAFile, "tls-ca", "", "Path to CA certificate for server verification")
	cmdutil.RegisterSecurityBoolFlag(HuntCmd.PersistentFlags(), &tlsSkipVerify, "tls-skip-verify", "hunter.tls.skip_verify", "Skip TLS certificate verification (INSECURE - testing only)")
	cmdutil.RegisterSecurityBoolFlag(HuntCmd.PersistentFlags(), &insecureAllowed, "insecure", "hunter.insecure", "Allow insecure connections without TLS (must be explicitly set)")

	// ESP-NULL Decapsulation (persistent for voip subcommand)
	cmdutil.RegisterBoolFlag(HuntCmd.PersistentFlags(), &espNull, espNullSetting, "", "Assume all ESP traffic is NULL-encrypted (skip content heuristics)")
	cmdutil.RegisterBoolFlag(HuntCmd.PersistentFlags(), &espHeuristic, espHeuristicSetting, "", "Detect ESP-NULL traffic by sniffing payload content (off by default)")
	cmdutil.RegisterCountFlag(HuntCmd.PersistentFlags(), &espICVSize, hunterESPICVSetting, "", "ESP ICV size in bytes (0, 8, 12, 16; -1 = auto-detect). Used with --esp-null or --esp-heuristic")
	HuntCmd.PersistentFlags().StringVar(&debugListen, "debug-listen", "", "Enable pprof debug HTTP listener on address (loopback only by default, e.g. 127.0.0.1:6060)")
	cmdutil.RegisterBoolFlag(HuntCmd.PersistentFlags(), &debugAllowNonLoopback, debugAccessSetting, "", "Allow pprof debug listener to bind non-loopback addresses")

	// Filter policy configuration
	HuntCmd.PersistentFlags().StringVar(&noFilterPolicy, hunterconfig.NoFilterPolicySetting.Flag, hunterconfig.NoFilterPolicySetting.Default, "Behavior when no filters are configured: 'allow' (match all) or 'deny' (match none)")
	HuntCmd.PersistentFlags().StringVar(&forwardMode, "forward-mode", "packets", "Upstream forwarding mode: packets or events")
	HuntCmd.PersistentFlags().String("packet-delivery-profile", "best-effort", "Raw packet delivery profile: best-effort or reliable")
	HuntCmd.PersistentFlags().String("packet-ack-scope", "", "Reliable raw receipt scope: receiver (default) or central")
	cmdutil.RegisterBoolFlag(HuntCmd.PersistentFlags(), &eventFallbackToPackets, eventFallbackSetting, "", "Allow an event-mode session to visibly fall back to packet forwarding when negotiation fails")
	HuntCmd.PersistentFlags().StringVar(&eventDeliveryProfile, "event-delivery-profile", "reliable", "Event delivery profile: reliable or memory-only")
	HuntCmd.PersistentFlags().String("event-destination-id", "", "Logical immediate receiver for event custody")
	HuntCmd.PersistentFlags().String("destination-access", "enabled", "Raw packet destination access: enabled or blocked (explicit enable requires fresh authenticated proof)")
	HuntCmd.PersistentFlags().String("event-destination-access", "enabled", "Event destination access: enabled or blocked (explicit enable requires authenticated Open)")
	HuntCmd.PersistentFlags().String("event-trusted-cert", "", "PEM certificate pinning the event receiver public key")
	HuntCmd.PersistentFlags().StringVar(&eventSpoolDir, "event-spool-dir", "/var/tmp/lippycat-event-spool", "Crash-recoverable event spool directory")
	cmdutil.RegisterUint64CountFlag(HuntCmd.PersistentFlags(), &eventSpoolMaxBytes, eventSpoolBytesSetting, "", "Maximum event spool size in bytes (0 = unlimited)")
	HuntCmd.PersistentFlags().DurationVar(&eventSpoolMaxAge, "event-spool-max-age", defaultEventSpoolMaxAge, "Maximum age of event batches in the spool (0 = unlimited)")
	HuntCmd.PersistentFlags().StringVar(&eventSpoolExhaustionPolicy, "event-spool-exhaustion-policy", "drop_oldest", "Event spool exhaustion policy: drop_oldest or drop_new")

	// Bind to viper for config file support
	_ = viper.BindPFlag("hunter.id", HuntCmd.PersistentFlags().Lookup("id"))
	// Also bind to old key for backward compatibility with config files
	_ = viper.BindPFlag("hunter.hunter_id", HuntCmd.PersistentFlags().Lookup("id"))
	_ = viper.BindPFlag("hunter.interfaces", HuntCmd.PersistentFlags().Lookup("interface"))
	_ = viper.BindPFlag("hunter.bpf_filter", HuntCmd.PersistentFlags().Lookup("filter"))
	_ = viper.BindPFlag("hunter.capture.snaplen", HuntCmd.PersistentFlags().Lookup("snaplen"))
	_ = viper.BindPFlag("hunter.buffer_size", HuntCmd.PersistentFlags().Lookup("buffer-size"))
	_ = viper.BindPFlag("hunter.sip_buffer_size", HuntCmd.PersistentFlags().Lookup("sip-buffer-size"))
	_ = viper.BindEnv("hunter.sip_buffer_size", "LIPPYCAT_HUNTER_SIP_BUFFER_SIZE")
	_ = viper.BindPFlag("hunter.batch_size", HuntCmd.PersistentFlags().Lookup("batch-size"))
	_ = viper.BindPFlag("hunter.batch_timeout_ms", HuntCmd.PersistentFlags().Lookup("batch-timeout"))
	_ = viper.BindPFlag("hunter.batch_queue_size", HuntCmd.PersistentFlags().Lookup("batch-queue-size"))
	_ = viper.BindPFlag("hunter.slow_interval_ms", HuntCmd.PersistentFlags().Lookup("slow-interval-ms"))
	if err := bindHunterResourceSettings(viper.GetViper(), eventPolicyFlags); err != nil {
		panic(err)
	}
	_ = viper.BindPFlag("promiscuous", HuntCmd.PersistentFlags().Lookup("promisc"))
	_ = viper.BindPFlag("pcap_buffer_size", HuntCmd.PersistentFlags().Lookup("pcap-buffer-size"))
	// GPU viper bindings (only in CUDA builds)
	BindGPUViperFlags(HuntCmd)
	_ = viper.BindPFlag("hunter.disk_buffer.enabled", HuntCmd.PersistentFlags().Lookup("disk-buffer"))
	_ = viper.BindPFlag("hunter.disk_buffer.dir", HuntCmd.PersistentFlags().Lookup("disk-buffer-dir"))
	_ = viper.BindPFlag("hunter.disk_buffer.max_mb", HuntCmd.PersistentFlags().Lookup("disk-buffer-max-mb"))
	_ = viper.BindPFlag("hunter.tls.cert_file", HuntCmd.PersistentFlags().Lookup("tls-cert"))
	_ = viper.BindPFlag("hunter.api_key", HuntCmd.PersistentFlags().Lookup("api-key"))
	_ = viper.BindEnv("hunter.api_key", "LIPPYCAT_HUNTER_API_KEY")
	_ = viper.BindPFlag("hunter.tls.key_file", HuntCmd.PersistentFlags().Lookup("tls-key"))
	_ = viper.BindPFlag("hunter.tls.ca_file", HuntCmd.PersistentFlags().Lookup("tls-ca"))
	_ = viper.BindPFlag("hunter.tls.skip_verify", HuntCmd.PersistentFlags().Lookup("tls-skip-verify"))
	_ = viper.BindPFlag("hunter.insecure", HuntCmd.PersistentFlags().Lookup("insecure"))
	policySetting := hunterconfig.NoFilterPolicySetting
	if err := viper.BindPFlag(policySetting.Key, HuntCmd.PersistentFlags().Lookup(policySetting.Flag)); err != nil {
		panic(fmt.Errorf("bind hunter no-filter policy flag: %w", err))
	}
	if err := viper.BindEnv(policySetting.Key, policySetting.Environment); err != nil {
		panic(fmt.Errorf("bind hunter no-filter policy environment: %w", err))
	}
	_ = viper.BindPFlag("hunter.forward_mode", HuntCmd.PersistentFlags().Lookup("forward-mode"))
	_ = viper.BindPFlag("hunter.packets.delivery_profile", HuntCmd.PersistentFlags().Lookup("packet-delivery-profile"))
	_ = viper.BindPFlag("hunter.packets.ack_scope", HuntCmd.PersistentFlags().Lookup("packet-ack-scope"))
	_ = viper.BindPFlag("hunter.events.fallback_to_packets", HuntCmd.PersistentFlags().Lookup("event-fallback-to-packets"))
	_ = viper.BindPFlag("hunter.events.delivery_profile", HuntCmd.PersistentFlags().Lookup("event-delivery-profile"))
	_ = viper.BindPFlag("hunter.events.destination_id", HuntCmd.PersistentFlags().Lookup("event-destination-id"))
	_ = viper.BindPFlag("hunter.destination_access", HuntCmd.PersistentFlags().Lookup("destination-access"))
	_ = viper.BindEnv("hunter.destination_access", "LIPPYCAT_HUNTER_DESTINATION_ACCESS")
	_ = viper.BindPFlag("hunter.events.destination_access", HuntCmd.PersistentFlags().Lookup("event-destination-access"))
	_ = viper.BindPFlag("hunter.events.trusted_cert", HuntCmd.PersistentFlags().Lookup("event-trusted-cert"))
	_ = viper.BindPFlag("hunter.events.spool.dir", HuntCmd.PersistentFlags().Lookup("event-spool-dir"))
	if err := bindHunterEventSpoolMaxBytes(viper.GetViper(), HuntCmd.PersistentFlags()); err != nil {
		panic(err)
	}
	if err := bindHunterEventSpoolMaxAge(viper.GetViper(), HuntCmd.PersistentFlags()); err != nil {
		panic(err)
	}
	_ = viper.BindPFlag("hunter.events.spool.exhaustion_policy", HuntCmd.PersistentFlags().Lookup("event-spool-exhaustion-policy"))

	// ESP-NULL decapsulation
	_ = viper.BindPFlag("esp_null", HuntCmd.PersistentFlags().Lookup("esp-null"))
	_ = viper.BindPFlag("esp_heuristic", HuntCmd.PersistentFlags().Lookup("esp-heuristic"))
	_ = viper.BindPFlag("esp_icv_size", HuntCmd.PersistentFlags().Lookup("esp-icv-size"))
	_ = viper.BindPFlag("hunter.debug_listen", HuntCmd.PersistentFlags().Lookup("debug-listen"))
	_ = viper.BindPFlag("hunter.debug_allow_non_loopback", HuntCmd.PersistentFlags().Lookup("debug-allow-non-loopback"))
	if err := bindHunterBooleanSettings(viper.GetViper(), eventPolicyFlags); err != nil {
		panic(err)
	}
	if err := bindHunterCommonSettings(viper.GetViper(), eventPolicyFlags); err != nil {
		panic(err)
	}
	if err := viper.BindEnv(hunterDiskDirectoryKey, hunterDiskDirectoryEnvironment); err != nil {
		panic(fmt.Errorf("bind hunter disk directory environment: %w", err))
	}
}

func runHunt(cmd *cobra.Command, args []string) error {
	common, err := resolveHunterCommonConfig(viper.GetViper(), eventPolicyFlags)
	if err != nil {
		return err
	}
	return runHuntProtocol(cmd, args, "generic", common.BPFFilter, nil, common)
}

func runHuntProtocol(cmd *cobra.Command, args []string, protocol, effectiveBPF string, configure func(*hunter.Config), candidates ...hunterCommonConfig) error {
	var common hunterCommonConfig
	if len(candidates) > 0 {
		common = candidates[0]
	} else {
		var err error
		common, err = resolveHunterCommonConfig(viper.GetViper(), eventPolicyFlags)
		if err != nil {
			return err
		}
	}
	logger.Info("Starting lippycat in hunter mode", "protocol", protocol)

	_, securityErr := cmdutil.ResolveSecurityTransport(viper.GetViper(), eventPolicyFlags, "hunter", false)
	if securityErr != nil {
		return securityErr
	}

	// Get configuration (flags override config file)
	config, err := buildHunterConfigChecked(protocolHunterConfigSpec(protocol, effectiveBPF), common)
	if err != nil {
		return err
	}
	if configure != nil {
		configure(&config)
	}
	if err := hunter.ValidateSecurityConfig(config); err != nil {
		return err
	}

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
		logger.Warn("  Enable TLS for production: --tls-ca=/path/to/ca.crt")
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

	logger.Info("Hunter configuration",
		"hunter_id", config.HunterID,
		"processor", config.ProcessorAddr,
		"interfaces", config.Interfaces,
		"buffer_size", config.BufferSize,
		"batch_size", config.BatchSize)

	return runCatalogHunterRuntime(config, protocol, hunterRuntimeHooks{})
}

func genericHunterConfigSpec(filter string) hunterConfigSpec {
	return protocolHunterConfigSpec("generic", filter)
}
