//go:build tap || all

package tap

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/auth"
	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sipretentionconfig"
	"github.com/endorses/lippycat/internal/pkg/smsconfig"
	"github.com/endorses/lippycat/internal/pkg/voip"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket/layers"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// TapTCPAssembler implements source.TCPAssembler for tap mode.
// It feeds TCP packets to the assembler for SIP stream reconstruction.
type TapTCPAssembler struct {
	assembler        *pipeline.ReassemblyEngine
	originalsOwner   *sipretention.Owner
	onRetentionError func(error)
	singleReplayFile bool
}

// NewTapTCPAssembler creates a TCP assembler wrapper for tap mode.
func NewTapTCPAssembler(assembler *pipeline.ReassemblyEngine) *TapTCPAssembler {
	return &TapTCPAssembler{assembler: assembler}
}

// AssemblePacket implements source.TCPAssembler.
// Reassembly supplies capture timestamps to the per-message packet handler.
func (a *TapTCPAssembler) AssemblePacket(pktInfo capture.PacketInfo) bool {
	packet := pktInfo.Packet
	if packet == nil || packet.NetworkLayer() == nil || packet.TransportLayer() == nil {
		return false
	}

	_, ok := packet.TransportLayer().(*layers.TCP)
	if !ok {
		return false
	}

	// Feed the packet to the TCP assembler for stream reconstruction
	kind := pipeline.SourceLiveCapture
	if pktInfo.SourcePath != "" || pktInfo.ObservationScope.InputFile() != "" {
		kind = pipeline.SourcePCAPReplay
	}
	env := captureadapter.FromPacketInfo(pktInfo, kind)
	assemblyContext, err := tapPacketContext(packet, env.Source)
	if err != nil {
		logger.Error("Refused tap TCP capture scope", "error", err)
		return false
	}
	if a.originalsOwner != nil && a.supportsOriginalLink(pktInfo) {
		retain := voip.RetainTCPOriginal
		if pktInfo.LinkType == layers.LinkTypeEthernet && pktInfo.FragmentOriginalRecords() != nil {
			switch {
			case kind == pipeline.SourceLiveCapture:
				retain = voip.RetainLiveFragmentTCPOriginal
			case a.singleReplayFile:
				retain = voip.RetainFiniteFragmentTCPOriginal
			}
		}
		original, release, err := retain(pktInfo, a.originalsOwner)
		if release != nil {
			defer release()
		}
		if err != nil {
			if a.onRetentionError != nil {
				a.onRetentionError(err)
			}
		} else if original != nil {
			assemblyContext.info.AncillaryData = append(assemblyContext.info.AncillaryData, original)
		}
	}
	if err := a.assembler.AssembleWithContext(env, assemblyContext); err != nil {
		logger.Error("Failed to assemble tap TCP packet", "error", err)
		return false
	}

	return true
}

func (a *TapTCPAssembler) supportsOriginalLink(info capture.PacketInfo) bool {
	return info.LinkType == layers.LinkTypeEthernet || info.LinkType == layers.LinkTypeRaw && a.singleReplayFile &&
		info.Provenance != nil && info.Provenance.Context.Format == offline.CaptureFormatPCAP
}

var (
	// VoIP-specific flags
	sipuser           string
	sipuserDeprecated string // deprecated, use sipuser (via --sip-user)

	// BPF filter optimization flags for VoIP
	udpOnly       bool
	sipPorts      string
	rtpPortRanges string

	// Pattern matching flags
	patternAlgorithm string
	patternBufferMB  int

	// TCP-specific configuration flags
	tcpPerformanceMode  string
	tcpSIPIdleTimeout   time.Duration
	tcpMaxStreams       int
	tcpReassemblyShards int

	// Per-call PCAP flags (VoIP-specific)
	perCallPcapEnabled    bool
	perCallPcapDir        string
	perCallPcapPattern    string
	pcapGracePeriod       time.Duration
	perCallPcapMaxIdle    time.Duration
	perCallPcapMaxWriters int
	pcapClosedCallTTL     time.Duration
	sipRetryWindow        time.Duration
)

var voipTapCmd = &cobra.Command{
	Use:   "voip",
	Short: "Standalone VoIP capture with full processor capabilities",
	Long: `Run lippycat in standalone VoIP tap mode.

VoIP tap mode combines local VoIP-optimized capture with full processor capabilities:
- Captures and analyzes SIP/RTP packets from local interfaces
- Provides per-call PCAP writing (separate SIP and RTP files)
- Serves TUI connections for monitoring
- Supports upstream forwarding in hierarchical mode

This is ideal for single-machine VoIP capture where you want:
- Call detection and per-call PCAP files
- Real-time call monitoring via TUI
- TCP SIP reassembly support
- Optional upstream forwarding

Example:
  lc tap voip --interface eth0 --sip-user alicent
  lc tap voip -i eth0 --per-call-pcap --per-call-pcap-dir /var/voip/pcaps
  lc tap voip -i eth0 --udp-only --sip-port 5060`,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		// Handle deprecated --sipuser flag migration to --sip-user
		if cmd.Flags().Changed("sipuser") {
			if cmd.Flags().Changed("sip-user") {
				return fmt.Errorf("cannot use both --sipuser (deprecated) and --sip-user; use --sip-user only")
			}
			logger.Warn("--sipuser is deprecated, use --sip-user instead")
		}
		return nil
	},
	RunE: runVoIPTap,
}

func init() {
	TapCmd.AddCommand(voipTapCmd)
	cmdutil.RegisterMediaAdmissionFlags(voipTapCmd, viper.GetViper(), "tap.voip.rtp_ebpf")
	_ = viper.BindEnv("tap.voip.rtp_ebpf.enabled", "LIPPYCAT_TAP_VOIP_RTP_EBPF_ENABLED")
	if err := smsconfig.RegisterFlags(voipTapCmd, viper.GetViper(), "tap.voip.sms"); err != nil {
		panic(err)
	}
	voipTapCmd.Flags().String("signalling-policy", "matched", "SIP source policy: matched, all or none")
	voipTapCmd.Flags().String("media-policy", "local", "Media selection authority: local or processor")
	_ = viper.BindPFlag("tap.voip.signalling_policy", voipTapCmd.Flags().Lookup("signalling-policy"))
	_ = viper.BindPFlag("tap.voip.media_policy", voipTapCmd.Flags().Lookup("media-policy"))

	// VoIP-specific flags
	// --sip-user is the new flag, --sipuser is deprecated
	voipTapCmd.Flags().StringVarP(&sipuser, "sip-user", "u", "", "SIP user/phone to match (comma-separated, supports wildcards: '*456789', 'alice*')")
	voipTapCmd.Flags().StringVar(&sipuserDeprecated, "sipuser", "", "")
	voipTapCmd.Flags().Lookup("sipuser").Deprecated = "use --sip-user instead"
	voipTapCmd.Flags().Lookup("sipuser").Hidden = true

	// BPF Filter Optimization Flags
	voipTapCmd.Flags().BoolVarP(&udpOnly, "udp-only", "U", false, "")
	voipTapCmd.Flags().Lookup("udp-only").Deprecated = "this flag misses TCP SIP traffic; use --sip-port instead for proper BPF filtering"
	voipTapCmd.Flags().Lookup("udp-only").Hidden = true
	voipTapCmd.Flags().StringVarP(&sipPorts, "sip-port", "S", "", "Restrict SIP capture to specific port(s), comma-separated (e.g., '5060' or '5060,5061,5080')")
	voipTapCmd.Flags().StringVarP(&rtpPortRanges, "rtp-port-range", "R", "", "Custom RTP port range(s), comma-separated (e.g., '8000-9000' or '8000-9000,40000-50000')")

	// Pattern Matching Algorithm Flags
	voipTapCmd.Flags().StringVar(&patternAlgorithm, "pattern-algorithm", "auto", "Pattern matching algorithm: 'auto', 'linear', 'aho-corasick'")
	voipTapCmd.Flags().IntVar(&patternBufferMB, "pattern-buffer-mb", 64, "Memory budget for pattern buffer in MB")

	// TCP Performance Mode
	voipTapCmd.Flags().StringVarP(&tcpPerformanceMode, "tcp-performance-mode", "M", "balanced", "TCP performance mode: 'minimal', 'balanced', 'high_performance', 'low_latency'")
	voipTapCmd.Flags().DurationVar(&tcpSIPIdleTimeout, "tcp-sip-idle-timeout", 0, "Idle timeout for SIP TCP connections (default: 120s, 0 = use default)")
	hunterconfig.RegisterTCPSIPStreamLimit(voipTapCmd, &tcpMaxStreams)
	voipTapCmd.Flags().IntVar(&tcpReassemblyShards, "tcp-reassembly-shards", 1, "Number of flow-sharded TCP reassembly assemblers (default: 1)")

	// Per-call PCAP (VoIP-specific)
	voipTapCmd.Flags().BoolVar(&perCallPcapEnabled, "per-call-pcap", false, "Enable per-call PCAP writing for VoIP traffic (default: enabled for tap voip)")
	voipTapCmd.Flags().StringVar(&perCallPcapDir, "per-call-pcap-dir", "./pcaps", "Directory for per-call PCAP files")
	voipTapCmd.Flags().StringVar(&perCallPcapPattern, "per-call-pcap-pattern", "{timestamp}_{callid}.pcap", "Filename pattern for per-call PCAP files")
	voipTapCmd.Flags().DurationVar(&pcapGracePeriod, "pcap-grace-period", 5*time.Second, "Grace period before closing PCAP files after call ends (for trailing RTP)")
	voipTapCmd.Flags().DurationVar(&perCallPcapMaxIdle, "per-call-pcap-max-idle", 10*time.Minute, "Close per-call PCAP writers after this idle time (0 = disabled)")
	voipTapCmd.Flags().IntVar(&perCallPcapMaxWriters, "per-call-pcap-max-writers", 0, "Soft active per-call PCAP writer pressure threshold (0 = disabled)")
	voipTapCmd.Flags().DurationVar(&pcapClosedCallTTL, "pcap-closed-call-ttl", time.Hour, "How long to suppress duplicate PCAP close handling for completed calls")
	voipTapCmd.Flags().DurationVar(&sipRetryWindow, "sip-retry-window", 2*time.Minute, "How long a failed INVITE can await a distinct retry under the same Call-ID")

	// Bind VoIP-specific flags to viper
	// Note: --voip-command is a persistent flag from TapCmd, already bound to tap.voip_command
	_ = viper.BindPFlag("tap.voip.sip_user", voipTapCmd.Flags().Lookup("sip-user"))
	// Also bind to old key for backward compatibility with config files
	_ = viper.BindPFlag("tap.voip.sipuser", voipTapCmd.Flags().Lookup("sip-user"))
	_ = viper.BindPFlag("tap.voip.udp_only", voipTapCmd.Flags().Lookup("udp-only"))
	_ = viper.BindPFlag("tap.voip.sip_ports", voipTapCmd.Flags().Lookup("sip-port"))
	_ = viper.BindPFlag("tap.voip.rtp_port_ranges", voipTapCmd.Flags().Lookup("rtp-port-range"))
	_ = viper.BindPFlag("tap.voip.pattern_algorithm", voipTapCmd.Flags().Lookup("pattern-algorithm"))
	_ = viper.BindPFlag("tap.voip.pattern_buffer_mb", voipTapCmd.Flags().Lookup("pattern-buffer-mb"))
	_ = viper.BindPFlag("tap.voip.tcp_performance_mode", voipTapCmd.Flags().Lookup("tcp-performance-mode"))
	if err := hunterconfig.BindTCPSIPIdle(viper.GetViper(), voipTapCmd.Flags()); err != nil {
		panic(err)
	}
	setting := hunterconfig.TCPSIPStreamLimitSetting
	if err := viper.BindPFlag(setting.Key, voipTapCmd.Flags().Lookup(setting.Flag)); err != nil {
		panic(fmt.Errorf("bind SIP TCP stream limit: %w", err))
	}
	_ = viper.BindPFlag("tap.voip.tcp_reassembly_shards", voipTapCmd.Flags().Lookup("tcp-reassembly-shards"))
	_ = viper.BindPFlag("tap.per_call_pcap.enabled", voipTapCmd.Flags().Lookup("per-call-pcap"))
	_ = viper.BindPFlag("tap.per_call_pcap.output_dir", voipTapCmd.Flags().Lookup("per-call-pcap-dir"))
	_ = viper.BindPFlag("tap.per_call_pcap.file_pattern", voipTapCmd.Flags().Lookup("per-call-pcap-pattern"))
	_ = viper.BindPFlag("tap.per_call_pcap.grace_period", voipTapCmd.Flags().Lookup("pcap-grace-period"))
	_ = viper.BindPFlag("tap.per_call_pcap.max_idle", voipTapCmd.Flags().Lookup("per-call-pcap-max-idle"))
	_ = viper.BindPFlag("tap.per_call_pcap.max_writers", voipTapCmd.Flags().Lookup("per-call-pcap-max-writers"))
	_ = viper.BindPFlag("tap.per_call_pcap.closed_call_ttl", voipTapCmd.Flags().Lookup("pcap-closed-call-ttl"))
	_ = viper.BindPFlag("tap.voip.sip_retry_window", voipTapCmd.Flags().Lookup("sip-retry-window"))
}

func runVoIPTap(cmd *cobra.Command, args []string) error {
	defer clearTapMediaAdmission(cmd)
	defer clearTapSMS(cmd)
	localConfig, err := tapVoIPCommandConfig(cmd)
	if err != nil {
		return err
	}
	mediaRuleConfig, err := tapMediaRuleCommandConfig(cmd)
	if err != nil {
		return err
	}
	if err := validateTapOfflineCommand(cmd); err != nil {
		return err
	}
	smsConfig, err := tapSMSConfig(cmd)
	if err != nil {
		return err
	}
	policies, err := tapCapturePolicies()
	if err != nil {
		return err
	}
	interfaceDomains, err := cmdutil.ReadInterfaceDomains(viper.GetViper(), "tap.voip.interface_domains")
	if err != nil {
		return err
	}
	admissionConfig, err := tapMediaAdmissionConfig(cmd)
	if err != nil {
		return err
	}

	streamConfig, err := tapSIPStreamConfig(localConfig)
	if err != nil {
		return err
	}
	logger.Info("Starting lippycat in standalone VoIP tap mode")

	security, securityErr := cmdutil.ResolveSecurityTransport(viper.GetViper(), filterStoreFlags, "tap", true)
	if securityErr != nil {
		return securityErr
	}

	// Build optimized BPF filter using VoIPFilterBuilder
	baseBPFFilter := cmdutil.GetStringConfig("tap.bpf_filter", bpfFilter)
	effectiveBPFFilter := baseBPFFilter

	// Parse BPF filter optimization flags
	voipUDPOnly := viper.GetBool("tap.voip.udp_only")
	voipSIPPorts := viper.GetString("tap.voip.sip_ports")
	voipRTPPortRanges := viper.GetString("tap.voip.rtp_port_ranges")

	// Warn if no SIP port filter is specified - all TCP will be captured
	if voipSIPPorts == "" && !voipUDPOnly {
		logger.Warn("No --sip-port specified: capturing all TCP traffic for SIP detection")
		logger.Warn("For better performance, use: --sip-port 5060 (or your SIP port)")
	}

	// Build VoIP filter if optimization flags are set
	if voipUDPOnly || voipSIPPorts != "" || voipRTPPortRanges != "" {
		parsedSIPPorts, err := voip.ParsePorts(voipSIPPorts)
		if err != nil {
			return fmt.Errorf("invalid --sip-port value: %w", err)
		}

		parsedRTPRanges, err := voip.ParsePortRanges(voipRTPPortRanges)
		if err != nil {
			return fmt.Errorf("invalid --rtp-port-range value: %w", err)
		}

		if policies.Media == voip.MediaProcessor && len(parsedRTPRanges) == 0 {
			parsedRTPRanges = []voip.PortRange{{Start: 1, End: 65535}}
		}
		builder := voip.NewVoIPFilterBuilder()
		filterConfig := voip.VoIPFilterConfig{
			SIPPorts:      parsedSIPPorts,
			RTPPortRanges: parsedRTPRanges,
			UDPOnly:       voipUDPOnly,
			BaseFilter:    baseBPFFilter,
		}
		effectiveBPFFilter = builder.Build(filterConfig)

		logger.Info("VoIP BPF filter optimization enabled",
			"udp_only", voipUDPOnly,
			"sip_ports", voipSIPPorts,
			"rtp_port_ranges", voipRTPPortRanges,
			"effective_filter", effectiveBPFFilter)
	} else if baseBPFFilter != "" && capture.ESPDecapEnabled() {
		// No VoIP optimization flags were set, so the VoIPFilterBuilder (which
		// admits ESP) is skipped and the raw base filter is used verbatim. A
		// port/udp base filter drops IPsec ESP (IP proto 50) at the kernel BPF,
		// which means ESP-NULL IMS SIP MESSAGE (SMS) never reaches the
		// decapsulateESPNull stage. Explicitly OR in the ESP clause so ESP is
		// admitted regardless of the --sip-port optimization. (An empty base
		// filter already captures everything, including ESP, so it is left as-is.)
		effectiveBPFFilter = fmt.Sprintf("(%s) or %s", baseBPFFilter, voip.ESPClause)

		logger.Info("ESP admission applied to base BPF filter",
			"base_filter", baseBPFFilter,
			"effective_filter", effectiveBPFFilter)
	}

	var admissionPolicy voip.AdmissionFilter
	if admissionConfig.Enabled {
		ports, err := voip.ParsePorts(voipSIPPorts)
		if err != nil {
			return err
		}
		ranges, err := voip.ParsePortRanges(voipRTPPortRanges)
		if err != nil {
			return err
		}
		admissionPolicy, err = voip.BuildAdmissionFilter(voip.VoIPFilterConfig{BaseFilter: baseBPFFilter, UDPOnly: voipUDPOnly, SIPPorts: ports, RTPPortRanges: ranges})
		if err != nil {
			return err
		}
		effectiveBPFFilter = admissionPolicy.Expression
	}

	// Set TCP performance mode in viper for VoIP processing
	viper.Set("voip.tcp_performance_mode", cmdutil.GetStringConfig("tap.voip.tcp_performance_mode", tcpPerformanceMode))
	viper.Set("voip.pattern_algorithm", cmdutil.GetStringConfig("tap.voip.pattern_algorithm", patternAlgorithm))
	viper.Set("voip.pattern_buffer_mb", cmdutil.GetIntConfig("tap.voip.pattern_buffer_mb", patternBufferMB))

	// Default to enabling per-call PCAP for VoIP mode if not explicitly set
	effectivePerCallPcap := cmdutil.GetBoolConfig("tap.per_call_pcap.enabled", perCallPcapEnabled)
	if !cmd.Flags().Changed("per-call-pcap") && !viper.IsSet("tap.per_call_pcap.enabled") {
		// VoIP mode should default to per-call PCAP enabled
		effectivePerCallPcap = true
	}

	// Build per-call PCAP config
	var pcapWriterConfig *processor.PcapWriterConfig
	if effectivePerCallPcap {
		pcapWriterConfig = &processor.PcapWriterConfig{
			Enabled:         true,
			OutputDir:       cmdutil.GetStringConfig("tap.per_call_pcap.output_dir", perCallPcapDir),
			FilePattern:     cmdutil.GetStringConfig("tap.per_call_pcap.file_pattern", perCallPcapPattern),
			MaxFileSize:     100 * 1024 * 1024,
			MaxFilesPerCall: 10,
			MaxIdle:         viper.GetDuration("tap.per_call_pcap.max_idle"),
			MaxWriters:      cmdutil.GetIntConfig("tap.per_call_pcap.max_writers", perCallPcapMaxWriters),
			BufferSize:      4096,
			SyncInterval:    5 * time.Second,
		}
	}

	callCompletionMonitorConfig := tapVoIPCompletionConfig()

	// Build auto-rotate PCAP config if enabled
	var autoRotateConfig *processor.AutoRotateConfig
	if cmdutil.GetBoolConfig("tap.auto_rotate_pcap.enabled", autoRotatePcapEnabled) {
		idleTimeoutStr := cmdutil.GetStringConfig("tap.auto_rotate_pcap.idle_timeout", autoRotatePcapIdleTimeout)
		idleTimeout, err := time.ParseDuration(idleTimeoutStr)
		if err != nil {
			return fmt.Errorf("invalid auto-rotate-idle-timeout: %w", err)
		}

		maxSizeStr := cmdutil.GetStringConfig("tap.auto_rotate_pcap.max_size", autoRotatePcapMaxSize)
		maxSize, err := cmdutil.ParseSizeString(maxSizeStr)
		if err != nil {
			return fmt.Errorf("invalid auto-rotate-max-size: %w", err)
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

	// Build command executor config if configured
	var commandExecutorConfig *processor.CommandExecutorConfig
	pcapCmd := cmdutil.GetStringConfig("tap.pcap_command", pcapCommand)
	voipCmd := cmdutil.GetStringConfig("tap.voip_command", voipCommand)
	if pcapCmd != "" || voipCmd != "" {
		timeoutStr := cmdutil.GetStringConfig("tap.command_timeout", commandTimeout)
		timeout, err := time.ParseDuration(timeoutStr)
		if err != nil {
			return fmt.Errorf("invalid command-timeout: %w", err)
		}

		commandExecutorConfig = &processor.CommandExecutorConfig{
			PcapCommand: pcapCmd,
			VoipCommand: voipCmd,
			Timeout:     timeout,
			Concurrency: cmdutil.GetIntConfig("tap.command_concurrency", commandConcurrency),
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
	effectiveTapID := mediaRuleConfig.ProcessorID

	// Build processor configuration
	eventQueue, structuredLogs := structuredLoggingConfig()
	config := processor.Config{
		EventQueueSize:              eventQueue,
		LogConfig:                   structuredLogs,
		ListenAddr:                  cmdutil.GetStringConfig("tap.listen_addr", listenAddr),
		ProcessorID:                 effectiveTapID,
		RelayOrigins:                viper.GetStringMapStringSlice("tap.relay_origins"),
		UpstreamAddr:                cmdutil.GetStringConfig("tap.processor_addr", processorAddr),
		MaxHunters:                  cmdutil.GetIntConfig("tap.max_hunters", maxHunters),
		MaxSubscribers:              cmdutil.GetIntConfig("tap.max_subscribers", maxSubscribers),
		EventAllowSensitiveFields:   cmdutil.GetBoolConfig("tap.events.allow_sensitive_fields", eventAllowSensitiveFields),
		EventAllowFileMetadata:      cmdutil.GetBoolConfig("tap.events.allow_file_metadata", eventAllowFileMetadata),
		WriteFile:                   cmdutil.GetStringConfig("tap.write_file", writeFile),
		DisplayStats:                true,
		PcapWriterConfig:            pcapWriterConfig,
		AutoRotateConfig:            autoRotateConfig,
		CallCompletionMonitorConfig: callCompletionMonitorConfig,
		CommandExecutorConfig:       commandExecutorConfig,
		EnableDetection:             cmdutil.GetBoolConfig("tap.enable_detection", enableDetection),
		TLSEnabled:                  !security.Insecure,
		TLSCertFile:                 cmdutil.GetStringConfig("tap.tls.cert_file", tlsCertFile),
		TLSKeyFile:                  cmdutil.GetStringConfig("tap.tls.key_file", tlsKeyFile),
		TLSCAFile:                   cmdutil.GetStringConfig("tap.tls.ca_file", tlsCAFile),
		TLSClientAuth:               security.ClientAuth,
		AuthConfig:                  authConfig,
		VirtualInterface:            cmdutil.GetBoolConfig("tap.virtual_interface", virtualInterface),
		VirtualInterfaceName:        cmdutil.GetStringConfig("tap.vif_name", virtualInterfaceName),
		VirtualInterfaceType:        cmdutil.GetStringConfig("tap.vif_type", vifType),
		VifBufferSize:               cmdutil.GetIntConfig("tap.vif_buffer_size", vifBufferSize),
		VifNetNS:                    cmdutil.GetStringConfig("tap.vif_netns", vifNetNS),
		VifDropPrivilegesUser:       cmdutil.GetStringConfig("tap.vif_drop_privileges", vifDropPrivileges),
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

	var admissionSession *admissionintegration.Session
	if admissionConfig.Enabled {
		options := admissionintegration.SessionOptions{SIPPorts: admissionPolicy.SIPPorts, UDPOnly: admissionPolicy.UDPOnly, ESPEnabled: capture.ESPDecapEnabled()}
		for _, r := range admissionPolicy.RTPPortRanges {
			options.RTPPortRanges = append(options.RTPPortRanges, admissionintegration.PortRange{Start: r.Start, End: r.End})
		}
		admissionSession, err = admissionintegration.NewSession(context.Background(), admissionConfig, options)
		if err != nil {
			return fmt.Errorf("initialize tap RTP eBPF admission: %w", err)
		}
		defer func() {
			if err := admissionSession.Close(); err != nil {
				logger.Error("Close tap RTP eBPF admission", "error", err)
			}
		}()
	}

	retainTCPOriginals := !config.LIEnabled && !config.LIHandover.Enabled && policies.Media == voip.MediaLocal &&
		policies.Signalling != voip.SignallingNone && (config.WriteFile != "" || pcapWriterConfig != nil)
	runtime, err := newTapRuntime(config, effectiveBPFFilter, protocolcatalog.MustLookup("voip"), tapRuntimeHooks{
		EventTransport:         tapPreparedEventTransport(cmd),
		PacketDedup:            tapPreparedPacketDedup(cmd),
		MediaRuleConfig:        &mediaRuleConfig,
		ApplicationIPSelectors: admissionSession != nil,
		ProcessorMedia:         policies.Media == voip.MediaProcessor,
		ConfigureSourceConfig: func(cfg *source.LocalSourceConfig) {
			cfg.RetainLiveTCPOriginals = retainTCPOriginals && len(cfg.OfflineFiles) == 0
			if admissionSession != nil {
				cfg.FilterInstaller = admissionSession.Installer()
				cfg.AdmissionStatus = admissionSession
			}
		},
		ConfigureGPU: func(gpuConfig GPUConfig) GPUConfig {
			// VoIP mode should always enable VoIP filtering.
			gpuConfig.EnableVoIPFilter = true
			return gpuConfig
		},
	})
	if err != nil {
		return err
	}
	runtimeStarted := false
	defer func() {
		if !runtimeStarted {
			if err := runtime.processor.Shutdown(); err != nil {
				logger.Error("Close unstarted tap runtime", "error", err)
			}
		}
	}()
	localSource := runtime.localSource
	if err := localSource.SetSIPRetention(streamConfig.SIPRetention); err != nil {
		return err
	}
	appFilter := runtime.appFilter
	if admissionSession != nil && policies.Media != voip.MediaProcessor {
		if err := appFilter.SetAdmissionPolicyPreparer(func(prefixes []netip.Prefix, noFilters bool) (sharedfilter.PreparedApplicationPolicy, error) {
			return admissionSession.PrepareSelectors(context.Background(), prefixes, noFilters)
		}); err != nil {
			return fmt.Errorf("initialize tap RTP selectors: %w", err)
		}
	}

	var remoteRules *tapMediaRules
	var remoteResolver voip.RemoteMediaResolver
	if policies.Media == voip.MediaProcessor {
		ruleConfig := runtime.processor.MediaRuleConfiguration()
		interfaceDomains, err = tapMediaDomains(ruleConfig, runtime.sourceConfig.Interfaces, interfaceDomains)
		if err != nil {
			return err
		}
		var controller *mediaadmission.Controller
		if admissionSession != nil {
			controller = admissionSession.Controller
		}
		remoteRules, err = newTapMediaRules(runtime.processor, ruleConfig, interfaceDomains, controller)
		if err != nil {
			return err
		}
		remoteResolver = remoteRules
		defer func() {
			if err := remoteRules.Close(); err != nil {
				logger.Error("Close tap media rules", "error", err)
			}
		}()
	}
	if len(interfaceDomains) > 0 {
		localSource.SetObservationDomains(interfaceDomains)
	}
	if err := localSource.SetCapturePolicies(policies, remoteResolver); err != nil {
		return err
	}
	if err := configureTapLearnedRuntime(runtime.processor, localSource, remoteRules); err != nil {
		return err
	}

	// Create VoIPProcessor for SIP/RTP metadata extraction
	// This enables per-call PCAP writing and RTP association in tap mode
	// Pass the ApplicationFilter so only matching calls are tracked
	voipProcConfig := voipprocessor.DefaultConfig()
	voipProcConfig.ObservationClock = localSource.ProtocolObservationClock()
	selectionPolicy := callregistry.StickySelectionPolicy{}
	voipProcConfig.SelectionPolicy = selectionPolicy
	voipProcConfig.ApplicationFilter = appFilter
	voipProcConfig.LocalSIPSelector = localConfig.Users
	// LocalSource reuses this verdict instead of re-matching each packet. It needs
	// the IDs regardless of LI: they also key the CallID->filterIDs cache that lets
	// RTP inherit its call's filter association.
	voipProcConfig.NeedFilterIDs = true
	voipProcConfig.CheckedFileCorrelationIsolation = policies.Media == voip.MediaLocal && runtime.processor.AllowsCheckedFileVoIPCorrelation()
	// Concurrent tracked calls are capped; beyond the cap the oldest call is
	// evicted, which drops its SDP-learned RTP port mapping. Only filter-matched
	// calls are tracked, so the default suits a normal target set — make it
	// tunable for deployments with many simultaneous targets.
	voipProcConfig.MaxCalls = cmdutil.GetIntConfig("voip.max_calls", voipProcConfig.MaxCalls)
	streamConfig.OnSIPRetentionError = localSource.ReportSIPRetentionError
	smsConfig.CheckedFileIsolation = localSource.IsFiniteReplay() && runtime.processor.AllowsCheckedFileVoIPCorrelation()
	if err := localSource.SetSMSConfig(smsConfig); err != nil {
		return err
	}
	localSource.SetSelectionPolicy(selectionPolicy)
	reassemblyShards := cmdutil.GetIntConfig("tap.voip.tcp_reassembly_shards", tcpReassemblyShards)
	streamConfig.TCPDiagnostics = localSource.EnsureTCPDiagnostics()
	runtime.capturePass = func(ctx context.Context) (tapCapturePass, error) {
		return newTapVoIPCapturePass(ctx, localSource, voipProcConfig, streamConfig, reassemblyShards, admissionSession, callCompletionMonitorConfig.GracePeriod, runtime.sourceConfig.Interfaces, tapVoIPSourcePolicy{
			Policies: policies, Resolver: remoteResolver, InterfaceDomains: interfaceDomains,
			RetainTCPOriginals: retainTCPOriginals, SingleReplayFile: len(runtime.sourceConfig.OfflineFiles) == 1,
		})
	}

	logger.Info("TCP SIP reassembly enabled for tap mode",
		"tcp_handler", "TapTCPHandler",
		"tcp_assembler", "reassembly.Assembler",
		"tcp_reassembly_shards", reassemblyShards,
		"injection_buffer", 1000)

	logger.Info("VoIP Tap configuration",
		"tap_id", effectiveTapID,
		"mode", runtime.mode,
		"interfaces", runtime.sourceConfig.Interfaces,
		"bpf_filter", runtime.sourceConfig.BPFFilter,
		"local_sip_selection", localConfig.Users.Configured(),
		"per_call_pcap", effectivePerCallPcap,
		"listen", config.ListenAddr,
		"tcp_performance_mode", tcpPerformanceMode,
		"pattern_algorithm", patternAlgorithm)

	var mediaLoop sync.WaitGroup
	defer mediaLoop.Wait()
	runtime.startHook = func(ctx context.Context) {
		if remoteRules != nil {
			mediaLoop.Add(1)
			go func() {
				defer mediaLoop.Done()
				if err := remoteRules.Run(ctx); err != nil && ctx.Err() == nil {
					logger.Error("Tap media control stopped", "error", err)
				}
			}()
		}
	}
	runtimeStarted = true
	return runtime.run("VoIP Tap node", config)
}

func tapVoIPCompletionConfig() *processor.CallCompletionMonitorConfig {
	return &processor.CallCompletionMonitorConfig{
		GracePeriod:   effectiveTapVoIPGrace(viper.GetDuration("tap.per_call_pcap.grace_period")),
		ClosedCallTTL: viper.GetDuration("tap.per_call_pcap.closed_call_ttl"),
		RetryWindow:   viper.GetDuration("tap.voip.sip_retry_window"),
	}
}

func tapSIPStreamConfig(selected tapVoIPConfig) (voip.Config, error) {
	config := *voip.GetConfig()
	limits, err := sipretentionconfig.Read(viper.GetViper())
	if err != nil {
		return config, err
	}
	config.SIPRetainedPayloadBytes, config.SIPRetainedMetadataBytes = limits.PayloadBytes, limits.MetadataBytes
	config.SIPRetention = sipretention.New(limits.PayloadBytes, limits.MetadataBytes)
	config.TCPSIPIdleTimeout = selected.TCPIdle
	config.MaxStreams = selected.MaxStreams
	return config, nil
}

func tapCapturePolicies() (voip.CapturePolicies, error) {
	return (voip.CapturePolicies{Signalling: voip.SignallingPolicy(viper.GetString("tap.voip.signalling_policy")), Media: voip.MediaPolicy(viper.GetString("tap.voip.media_policy"))}).Normalize()
}

// Publication mappings are explicit source-domain authority. Source routing and
// the in-process subscriber must use the same local numbering.
func tapMediaDomains(config processor.MediaRulesConfig, interfaces []string, configured map[string]mediaadmission.DomainID) (map[string]mediaadmission.DomainID, error) {
	result := make(map[string]mediaadmission.DomainID)
	for _, id := range []string{"*", config.ProcessorID + "-local"} {
		for _, mapping := range config.Sources {
			if mapping.HunterID == id {
				result[mapping.Interface] = mapping.HunterDomain
			}
		}
	}
	for _, list := range interfaces {
		for _, iface := range strings.Split(list, ",") {
			iface = strings.TrimSpace(iface)
			domain, mapped := result[iface]
			if !mapped {
				return nil, fmt.Errorf("processor media requires an explicit local source mapping for interface %s", iface)
			}
			if supplied, ok := configured[iface]; ok && supplied != domain {
				return nil, fmt.Errorf("tap local source mapping conflicts with interface domain for %s", iface)
			}
		}
	}
	return result, nil
}

// configureTapLearnedRuntime attaches additional typed adapters to the same
// capture path and store used by VoIP. Ordinary VoIP-only deployments retain
// their existing evidence representation and release checks.
func configureTapLearnedRuntime(p *processor.Processor, local *source.LocalSource, rules *tapMediaRules) error {
	if rules == nil || len(p.LearnedRuleAdapters()) == 0 {
		return nil
	}
	if err := local.SetLearnedRuntime(rules.runtime, rules.ValidateLearnedProof, p.LearnedCapturePolicySnapshot); err != nil {
		return fmt.Errorf("configure local learned capture: %w", err)
	}
	return nil
}
