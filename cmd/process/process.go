//go:build processor || all

package process

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/auth"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/debugserver"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/logflags"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/signals"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var ProcessCmd = &cobra.Command{
	Use:   "process",
	Short: "Run as processor node (central aggregation)",
	Long: `Run lippycat in processor mode.

Processor nodes receive packets from multiple hunter nodes via gRPC,
aggregate them, and optionally forward filtered traffic upstream to
another processor (hierarchical mode).

Processors manage filter distribution to connected hunters and
provide monitoring APIs for TUI clients.

Examples:
  # Basic processor with TLS (default, requires certs)
  lc process --listen :55555 --tls-cert server.crt --tls-key server.key

  # Hierarchical mode (forward to upstream processor)
  lc process --listen :55555 --processor parent:55555 --tls-cert server.crt --tls-key server.key

  # With per-call PCAP and command hooks
  lc process --listen :55555 \
    --per-call-pcap --per-call-pcap-dir /var/voip/calls \
    --pcap-command 'gzip %pcap%'

  # Lawful Interception (requires -tags li build)
  lc process --listen :55555 --tls-cert server.crt --tls-key server.key \
    --li-enabled \
    --li-x1-listen :8443 \
    --li-x1-tls-cert x1-server.crt --li-x1-tls-key x1-server.key \
    --li-x1-tls-ca admf-ca.crt \
    --li-delivery-tls-cert delivery.crt --li-delivery-tls-key delivery.key \
    --li-delivery-tls-ca mdf-ca.crt`,
	PreRunE: func(cmd *cobra.Command, args []string) error {
		if _, err := detector.ResolveLimits(viper.GetViper()); err != nil {
			return err
		}
		if err := capture.ValidateIPDefragConfig(); err != nil {
			return err
		}
		if _, err := cmdutil.ResolveSecurityTransport(viper.GetViper(), filterStoreFlags, "processor", true); err != nil {
			return err
		}
		if err := validateEventAccessIntent(cmd); err != nil {
			return err
		}
		if err := prepareProcessMediaRuleSettings(cmd); err != nil {
			return err
		}
		if err := debugserver.StartPprofFromConfig(
			cmdutil.GetStringConfig("processor.debug_listen", debugListen),
			cmdutil.GetBoolConfig("processor.debug_allow_non_loopback", debugAllowNonLoopback),
		); err != nil {
			return err
		}
		// Handle deprecated --processor-id flag migration to --id
		if cmd.Flags().Changed("processor-id") {
			if cmd.Flags().Changed("id") {
				return fmt.Errorf("cannot use both --processor-id (deprecated) and --id; use --id only")
			}
			processorID = processorIDDeprecated
			logger.Warn("--processor-id is deprecated, use --id instead")
		}
		// Handle deprecated --upstream flag migration to --processor
		if cmd.Flags().Changed("upstream") {
			if cmd.Flags().Changed("processor") || cmd.Flags().Changed("processors") {
				return fmt.Errorf("cannot combine --upstream with --processor or --processors")
			}
			processorAddr = upstreamAddrDeprecated
			logger.Warn("--upstream is deprecated, use --processor instead")
		}
		return nil
	},
	RunE: runProcess,
}

var (
	listenAddr                 string
	processorID                string // renamed from processor-id, now --id
	processorIDDeprecated      string // deprecated, use processorID
	processorAddr              string // renamed from upstreamAddr
	upstreamAddrDeprecated     string // deprecated, use processorAddr
	forwardMode                string
	eventFallbackToPackets     bool
	eventDeliveryProfile       string
	eventSpoolDir              string
	eventSpoolMaxBytes         uint64
	eventSpoolMaxAge           time.Duration
	eventSpoolExhaustionPolicy string
	maxHunters                 int
	maxSubscribers             int
	eventAllowSensitiveFields  bool
	eventAllowFileMetadata     bool
	eventIngressProfile        string
	eventIngressWALDir         string
	eventIngressWALMaxBytes    int64
	eventIngressMaxBatchBytes  int
	writeFile                  string
	displayStats               bool
	enableDetection            bool
	filterFile                 string
	// TLS flags (TLS is enabled by default unless --insecure is set)
	tlsCertFile     string
	tlsKeyFile      string
	tlsCAFile       string
	tlsClientAuth   bool
	insecureAllowed bool
	// API Key Authentication flags
	apiKeyAuthEnabled bool
	// Per-call PCAP flags
	perCallPcapEnabled    bool
	perCallPcapDir        string
	perCallPcapPattern    string
	perCallPcapMaxIdle    time.Duration
	perCallPcapMaxWriters int
	pcapClosedCallTTL     time.Duration
	sipRetryWindow        time.Duration
	sipDiversionWindow    time.Duration
	// Auto-rotate PCAP flags
	autoRotatePcapEnabled     bool
	autoRotatePcapDir         string
	autoRotatePcapPattern     string
	autoRotatePcapIdleTimeout string
	autoRotatePcapMaxSize     string
	// Virtual interface flags
	virtualInterface     bool
	virtualInterfaceName string
	vifType              string
	vifBufferSize        int
	vifNetNS             string
	vifDropPrivileges    string
	// Command hook flags
	pcapCommand        string
	voipCommand        string
	commandTimeout     string
	commandConcurrency int
	// DNS tunneling detection command hook flags
	tunnelingCommand   string
	tunnelingThreshold float64
	tunnelingDebounce  string
	// TLS keylog flags (for decryption support)
	tlsKeylogDir string
	// Debug/pprof flags
	debugListen           string
	debugAllowNonLoopback bool
	structuredLogFlags    logflags.Values
)

var eventTransportFlags *pflag.FlagSet

func init() {
	eventTransportFlags = ProcessCmd.Flags()
	cmdutil.InstallSecurityFlagErrors(ProcessCmd)
	_ = viper.BindEnv("processor.tls.client_auth", "LIPPYCAT_PROCESSOR_TLS_CLIENT_AUTH")
	_ = viper.BindEnv("processor.insecure", "LIPPYCAT_PROCESSOR_INSECURE")
	// Required flags
	ProcessCmd.Flags().StringVarP(&listenAddr, "listen", "l", fmt.Sprintf(":%d", constants.DefaultGRPCPort), "Listen address for hunter connections (host:port)")

	// Processor configuration
	// --id is the new flag, --processor-id is deprecated
	ProcessCmd.Flags().StringVarP(&processorID, "id", "I", "", "Unique processor identifier (default: hostname)")
	ProcessCmd.Flags().StringVar(&processorIDDeprecated, "processor-id", "", "")
	ProcessCmd.Flags().Lookup("processor-id").Deprecated = "use --id instead"
	ProcessCmd.Flags().Lookup("processor-id").Hidden = true
	// Upstream forwarding (--processor is the new name, --upstream is deprecated)
	ProcessCmd.Flags().StringVarP(&processorAddr, "processor", "P", "", "Upstream processor address for hierarchical mode (host:port)")
	failover.Register(ProcessCmd.Flags(), viper.GetViper(), "processor")
	ProcessCmd.Flags().StringVar(&upstreamAddrDeprecated, "upstream", "", "")
	ProcessCmd.Flags().Lookup("upstream").Deprecated = "use --processor instead"
	ProcessCmd.Flags().Lookup("upstream").Hidden = true
	ProcessCmd.Flags().StringVar(&forwardMode, "forward-mode", "packets", "Upstream forwarding mode: packets or events")
	ProcessCmd.Flags().BoolVar(&eventFallbackToPackets, "event-fallback-to-packets", false, "Allow an event-mode upstream session to visibly fall back to packet forwarding when negotiation fails")
	ProcessCmd.Flags().StringVar(&eventDeliveryProfile, "event-delivery-profile", "reliable", "Upstream event delivery profile: reliable or memory-only")
	ProcessCmd.Flags().String("event-destination-id", "", "Logical immediate receiver for event custody")
	ProcessCmd.Flags().String("event-destination-access", "enabled", "Upstream event destination access: enabled or blocked (explicit enable requires authenticated Open)")
	ProcessCmd.Flags().String("event-trusted-cert", "", "PEM certificate pinning the event receiver public key")
	ProcessCmd.Flags().String("event-ingress-destination-id", "", "Logical event custody identity served by this node")
	ProcessCmd.Flags().StringVar(&eventSpoolDir, "event-spool-dir", "/var/tmp/lippycat-processor-event-spool", "Crash-recoverable upstream event spool directory")
	ProcessCmd.Flags().Uint64Var(&eventSpoolMaxBytes, "event-spool-max-bytes", 1<<30, "Maximum upstream event spool size in bytes (0 = unlimited)")
	ProcessCmd.Flags().DurationVar(&eventSpoolMaxAge, "event-spool-max-age", 24*time.Hour, "Maximum age of upstream event batches in the spool (0 = unlimited)")
	ProcessCmd.Flags().StringVar(&eventSpoolExhaustionPolicy, "event-spool-exhaustion-policy", "drop_oldest", "Upstream event spool exhaustion policy: drop_oldest or drop_new")
	ProcessCmd.Flags().IntVarP(&maxHunters, "max-hunters", "m", constants.DefaultMaxHunters, "Maximum number of concurrent hunter connections (0 = unlimited)")
	ProcessCmd.Flags().IntVarP(&maxSubscribers, "max-subscribers", "", constants.DefaultMaxSubscribers, "Maximum number of concurrent TUI/monitoring subscribers (0 = unlimited)")
	ProcessCmd.Flags().BoolVar(&eventAllowSensitiveFields, "event-allow-sensitive-fields", false, "Allow event subscribers to request sensitive HTTP, SMTP, and file fields")
	ProcessCmd.Flags().BoolVar(&eventAllowFileMetadata, "event-allow-file-metadata", false, "Allow event subscribers to request file metadata (never file content)")
	ProcessCmd.Flags().StringVar(&eventIngressProfile, "event-ingress-profile", "memory-only", "Event ingestion acknowledgement profile: reliable or memory-only")
	ProcessCmd.Flags().StringVar(&eventIngressWALDir, "event-ingress-wal-dir", "", "Event ingress WAL directory (required for reliable profile)")
	ProcessCmd.Flags().Int64Var(&eventIngressWALMaxBytes, "event-ingress-wal-max-bytes", 1<<30, "Maximum event ingress WAL size in bytes")
	ProcessCmd.Flags().IntVar(&eventIngressMaxBatchBytes, "event-ingress-max-batch-bytes", 4<<20, "Maximum accepted event batch size in bytes")
	ProcessCmd.Flags().StringVarP(&writeFile, "write-file", "w", "", "Write received packets to PCAP file")
	ProcessCmd.Flags().BoolVarP(&displayStats, "stats", "s", true, "Display statistics")
	ProcessCmd.Flags().BoolVarP(&enableDetection, "enable-detection", "d", true, "Enable centralized protocol detection (default: true)")
	ProcessCmd.Flags().StringVarP(&filterFile, "filter-file", "f", "", "Managed filter store path (default: ~/.config/lippycat/filters.yaml or filters.enc, selected by store mode)")
	filterStoreFlags = ProcessCmd.Flags()
	if err := cmdutil.RegisterFilterStoreFlags(filterStoreFlags, viper.GetViper(), "processor"); err != nil {
		panic(err)
	}

	// TLS configuration (security)
	// TLS is enabled by default unless --insecure is explicitly set
	ProcessCmd.Flags().StringVar(&tlsCertFile, "tls-cert", "", "Path to server TLS certificate")
	ProcessCmd.Flags().StringVar(&tlsKeyFile, "tls-key", "", "Path to server TLS key")
	ProcessCmd.Flags().StringVar(&tlsCAFile, "tls-ca", "", "Path to CA certificate for client verification (mutual TLS)")
	cmdutil.RegisterSecurityBoolFlag(ProcessCmd.Flags(), &tlsClientAuth, "tls-client-auth", "processor.tls.client_auth", "Require client certificate authentication (mutual TLS)")
	cmdutil.RegisterSecurityBoolFlag(ProcessCmd.Flags(), &insecureAllowed, "insecure", "processor.insecure", "Allow insecure connections without TLS (must be explicitly set)")

	// API Key Authentication
	ProcessCmd.Flags().BoolVar(&apiKeyAuthEnabled, "api-key-auth", false, "Enable API key authentication (config file required for keys)")

	// Per-call PCAP writing
	ProcessCmd.Flags().BoolVar(&perCallPcapEnabled, "per-call-pcap", false, "Enable per-call PCAP writing for VoIP traffic")
	ProcessCmd.Flags().StringVar(&perCallPcapDir, "per-call-pcap-dir", "./pcaps", "Directory for per-call PCAP files")
	ProcessCmd.Flags().StringVar(&perCallPcapPattern, "per-call-pcap-pattern", "{timestamp}_{callid}.pcap", "Filename pattern for per-call PCAP files (supports {callid}, {from}, {to}, {timestamp})")
	ProcessCmd.Flags().DurationVar(&perCallPcapMaxIdle, "per-call-pcap-max-idle", 10*time.Minute, "Close per-call PCAP writers after this idle time (0 = disabled)")
	ProcessCmd.Flags().IntVar(&perCallPcapMaxWriters, "per-call-pcap-max-writers", 0, "Soft active per-call PCAP writer pressure threshold (0 = disabled)")
	ProcessCmd.Flags().DurationVar(&pcapClosedCallTTL, "pcap-closed-call-ttl", time.Hour, "How long to suppress duplicate PCAP close handling for completed calls")
	ProcessCmd.Flags().DurationVar(&sipRetryWindow, "sip-retry-window", 2*time.Minute, "How long a failed INVITE can await a distinct retry under the same Call-ID")
	ProcessCmd.Flags().DurationVar(&sipDiversionWindow, "sip-diversion-window", 0, "How long an unanswered INVITE can await a diversion under the same Call-ID (0 = use PCAP grace period)")

	// Auto-rotate PCAP writing
	ProcessCmd.Flags().BoolVar(&autoRotatePcapEnabled, "auto-rotate-pcap", false, "Enable auto-rotating PCAP writing for non-VoIP traffic")
	ProcessCmd.Flags().StringVar(&autoRotatePcapDir, "auto-rotate-pcap-dir", "./auto-rotate-pcaps", "Directory for auto-rotating PCAP files")
	ProcessCmd.Flags().StringVar(&autoRotatePcapPattern, "auto-rotate-pcap-pattern", "{timestamp}.pcap", "Filename pattern for auto-rotating PCAP files (supports {timestamp})")
	ProcessCmd.Flags().StringVar(&autoRotatePcapIdleTimeout, "auto-rotate-idle-timeout", "30s", "Close PCAP file after this idle time (e.g., 30s, 1m)")
	ProcessCmd.Flags().StringVar(&autoRotatePcapMaxSize, "auto-rotate-max-size", "100M", "Maximum PCAP file size before rotation (e.g., 100M, 1G)")

	// Virtual Interface flags
	ProcessCmd.Flags().BoolVarP(&virtualInterface, "virtual-interface", "V", false, "Enable virtual network interface for packet injection")
	ProcessCmd.Flags().StringVar(&virtualInterfaceName, "vif-name", "lc0", "Virtual interface name (default: lc0)")
	ProcessCmd.Flags().StringVar(&vifType, "vif-type", "tap", "Virtual interface type: tap (Layer 2) or tun (Layer 3)")
	ProcessCmd.Flags().IntVar(&vifBufferSize, "vif-buffer-size", 65536, "Injection queue buffer size (packets)")
	ProcessCmd.Flags().StringVar(&vifNetNS, "vif-netns", "", "Network namespace for interface isolation (requires CAP_SYS_ADMIN)")
	ProcessCmd.Flags().StringVar(&vifDropPrivileges, "vif-drop-privileges", "", "Drop privileges to specified user after interface creation (requires running as root)")

	// Command hook flags (PCAP file events)
	ProcessCmd.Flags().StringVar(&pcapCommand, "pcap-command", "", "Command to execute when PCAP file closes (supports %pcap% placeholder)")
	ProcessCmd.Flags().StringVar(&voipCommand, "voip-command", "", "Command to execute when VoIP call completes (supports %callid%, %dirname%, %caller%, %called%, %calldate%)")
	ProcessCmd.Flags().StringVar(&commandTimeout, "command-timeout", "30s", "Timeout for command execution (e.g., 30s, 1m)")
	ProcessCmd.Flags().IntVar(&commandConcurrency, "command-concurrency", 10, "Maximum concurrent command executions")

	// DNS tunneling detection command hook
	ProcessCmd.Flags().StringVar(&tunnelingCommand, "tunneling-command", "", "Command to execute when DNS tunneling detected (supports %domain%, %score%, %entropy%, %queries%, %srcips%, %hunter%, %timestamp%)")
	ProcessCmd.Flags().Float64Var(&tunnelingThreshold, "tunneling-threshold", 0.7, "DNS tunneling score threshold for triggering command (0.0-1.0)")
	ProcessCmd.Flags().StringVar(&tunnelingDebounce, "tunneling-debounce", "5m", "Minimum time between alerts per domain (e.g., 5m, 30s)")

	// LI (Lawful Interception) flags - requires build with -tags li
	RegisterLIFlags(ProcessCmd)

	// TLS keylog flags (for decryption support)
	ProcessCmd.Flags().StringVar(&tlsKeylogDir, "tls-keylog-dir", "", "Directory to write TLS session keys (NSS keylog format, Wireshark-compatible)")
	ProcessCmd.Flags().StringVar(&debugListen, "debug-listen", "", "Enable pprof debug HTTP listener on address (loopback only by default, e.g. 127.0.0.1:6060)")
	ProcessCmd.Flags().BoolVar(&debugAllowNonLoopback, "debug-allow-non-loopback", false, "Allow pprof debug listener to bind non-loopback addresses")
	logflags.Register(ProcessCmd.Flags(), &structuredLogFlags, true)

	// Bind to viper for config file support
	_ = viper.BindPFlag("processor.listen_addr", ProcessCmd.Flags().Lookup("listen"))
	_ = viper.BindPFlag("processor.id", ProcessCmd.Flags().Lookup("id"))
	// Also bind to old key for backward compatibility with config files
	_ = viper.BindPFlag("processor.processor_id", ProcessCmd.Flags().Lookup("id"))
	_ = viper.BindPFlag("processor.processor_addr", ProcessCmd.Flags().Lookup("processor"))
	// Also bind to old key for backward compatibility with config files
	_ = viper.BindPFlag("processor.upstream_addr", ProcessCmd.Flags().Lookup("processor"))
	_ = viper.BindPFlag("processor.forward_mode", ProcessCmd.Flags().Lookup("forward-mode"))
	_ = viper.BindPFlag("processor.events.fallback_to_packets", ProcessCmd.Flags().Lookup("event-fallback-to-packets"))
	_ = viper.BindPFlag("processor.events.delivery_profile", ProcessCmd.Flags().Lookup("event-delivery-profile"))
	_ = viper.BindPFlag("processor.events.destination_id", ProcessCmd.Flags().Lookup("event-destination-id"))
	_ = viper.BindPFlag("processor.events.destination_access", ProcessCmd.Flags().Lookup("event-destination-access"))
	_ = viper.BindPFlag("processor.events.trusted_cert", ProcessCmd.Flags().Lookup("event-trusted-cert"))
	_ = viper.BindPFlag("processor.events.ingress.destination_id", ProcessCmd.Flags().Lookup("event-ingress-destination-id"))
	_ = viper.BindPFlag("processor.events.spool.dir", ProcessCmd.Flags().Lookup("event-spool-dir"))
	_ = viper.BindPFlag("processor.events.spool.max_bytes", ProcessCmd.Flags().Lookup("event-spool-max-bytes"))
	_ = viper.BindPFlag("processor.events.spool.max_age", ProcessCmd.Flags().Lookup("event-spool-max-age"))
	_ = viper.BindPFlag("processor.events.spool.exhaustion_policy", ProcessCmd.Flags().Lookup("event-spool-exhaustion-policy"))
	_ = viper.BindPFlag("processor.max_hunters", ProcessCmd.Flags().Lookup("max-hunters"))
	_ = viper.BindPFlag("processor.max_subscribers", ProcessCmd.Flags().Lookup("max-subscribers"))
	_ = viper.BindPFlag("processor.events.allow_sensitive_fields", ProcessCmd.Flags().Lookup("event-allow-sensitive-fields"))
	_ = viper.BindPFlag("processor.events.allow_file_metadata", ProcessCmd.Flags().Lookup("event-allow-file-metadata"))
	_ = viper.BindPFlag("processor.events.ingress.profile", ProcessCmd.Flags().Lookup("event-ingress-profile"))
	_ = viper.BindPFlag("processor.events.ingress.wal_dir", ProcessCmd.Flags().Lookup("event-ingress-wal-dir"))
	_ = viper.BindPFlag("processor.events.ingress.wal_max_bytes", ProcessCmd.Flags().Lookup("event-ingress-wal-max-bytes"))
	_ = viper.BindPFlag("processor.events.ingress.max_batch_bytes", ProcessCmd.Flags().Lookup("event-ingress-max-batch-bytes"))
	_ = viper.BindPFlag("processor.write_file", ProcessCmd.Flags().Lookup("write-file"))
	_ = viper.BindPFlag("processor.display_stats", ProcessCmd.Flags().Lookup("stats"))
	_ = viper.BindPFlag("processor.enable_detection", ProcessCmd.Flags().Lookup("enable-detection"))
	_ = viper.BindPFlag("processor.tls.cert_file", ProcessCmd.Flags().Lookup("tls-cert"))
	_ = viper.BindPFlag("processor.tls.key_file", ProcessCmd.Flags().Lookup("tls-key"))
	_ = viper.BindPFlag("processor.tls.ca_file", ProcessCmd.Flags().Lookup("tls-ca"))
	_ = viper.BindPFlag("processor.tls.client_auth", ProcessCmd.Flags().Lookup("tls-client-auth"))
	_ = viper.BindPFlag("processor.insecure", ProcessCmd.Flags().Lookup("insecure"))
	_ = viper.BindPFlag("security.api_keys.enabled", ProcessCmd.Flags().Lookup("api-key-auth"))
	_ = viper.BindPFlag("processor.per_call_pcap.enabled", ProcessCmd.Flags().Lookup("per-call-pcap"))
	_ = viper.BindPFlag("processor.per_call_pcap.output_dir", ProcessCmd.Flags().Lookup("per-call-pcap-dir"))
	_ = viper.BindPFlag("processor.per_call_pcap.file_pattern", ProcessCmd.Flags().Lookup("per-call-pcap-pattern"))
	_ = viper.BindPFlag("processor.per_call_pcap.max_idle", ProcessCmd.Flags().Lookup("per-call-pcap-max-idle"))
	_ = viper.BindPFlag("processor.per_call_pcap.max_writers", ProcessCmd.Flags().Lookup("per-call-pcap-max-writers"))
	_ = viper.BindPFlag("processor.per_call_pcap.closed_call_ttl", ProcessCmd.Flags().Lookup("pcap-closed-call-ttl"))
	_ = viper.BindPFlag("processor.voip.sip_retry_window", ProcessCmd.Flags().Lookup("sip-retry-window"))
	_ = viper.BindPFlag("processor.voip.sip_diversion_window", ProcessCmd.Flags().Lookup("sip-diversion-window"))
	_ = viper.BindEnv("processor.voip.sip_diversion_window", "LIPPYCAT_PROCESSOR_VOIP_SIP_DIVERSION_WINDOW")
	_ = viper.BindPFlag("processor.auto_rotate_pcap.enabled", ProcessCmd.Flags().Lookup("auto-rotate-pcap"))
	_ = viper.BindPFlag("processor.auto_rotate_pcap.output_dir", ProcessCmd.Flags().Lookup("auto-rotate-pcap-dir"))
	_ = viper.BindPFlag("processor.auto_rotate_pcap.file_pattern", ProcessCmd.Flags().Lookup("auto-rotate-pcap-pattern"))
	_ = viper.BindPFlag("processor.auto_rotate_pcap.idle_timeout", ProcessCmd.Flags().Lookup("auto-rotate-idle-timeout"))
	_ = viper.BindPFlag("processor.auto_rotate_pcap.max_size", ProcessCmd.Flags().Lookup("auto-rotate-max-size"))
	_ = viper.BindPFlag("processor.virtual_interface", ProcessCmd.Flags().Lookup("virtual-interface"))
	_ = viper.BindPFlag("processor.vif_name", ProcessCmd.Flags().Lookup("vif-name"))
	_ = viper.BindPFlag("processor.vif_type", ProcessCmd.Flags().Lookup("vif-type"))
	_ = viper.BindPFlag("processor.vif_buffer_size", ProcessCmd.Flags().Lookup("vif-buffer-size"))
	_ = viper.BindPFlag("processor.vif_netns", ProcessCmd.Flags().Lookup("vif-netns"))
	_ = viper.BindPFlag("processor.vif_drop_privileges", ProcessCmd.Flags().Lookup("vif-drop-privileges"))
	_ = viper.BindPFlag("processor.pcap_command", ProcessCmd.Flags().Lookup("pcap-command"))
	_ = viper.BindPFlag("processor.voip_command", ProcessCmd.Flags().Lookup("voip-command"))
	_ = viper.BindPFlag("processor.command_timeout", ProcessCmd.Flags().Lookup("command-timeout"))
	_ = viper.BindPFlag("processor.command_concurrency", ProcessCmd.Flags().Lookup("command-concurrency"))
	// DNS tunneling detection viper bindings
	_ = viper.BindPFlag("processor.tunneling_command", ProcessCmd.Flags().Lookup("tunneling-command"))
	_ = viper.BindPFlag("processor.tunneling_threshold", ProcessCmd.Flags().Lookup("tunneling-threshold"))
	_ = viper.BindPFlag("processor.tunneling_debounce", ProcessCmd.Flags().Lookup("tunneling-debounce"))
	// LI viper bindings - requires build with -tags li
	BindLIViperFlags(ProcessCmd)
	// TLS keylog viper bindings
	_ = viper.BindPFlag("processor.tls_keylog.output_dir", ProcessCmd.Flags().Lookup("tls-keylog-dir"))
	_ = viper.BindPFlag("processor.debug_listen", ProcessCmd.Flags().Lookup("debug-listen"))
	_ = viper.BindPFlag("processor.debug_allow_non_loopback", ProcessCmd.Flags().Lookup("debug-allow-non-loopback"))
}

func processSIPDiversionWindow(config *viper.Viper) (time.Duration, error) {
	const key = "processor.voip.sip_diversion_window"
	if !config.IsSet(key) {
		return 0, nil
	}
	window, err := time.ParseDuration(config.GetString(key))
	if err != nil {
		return 0, fmt.Errorf("%s must be a Go duration: %w", key, err)
	}
	if window < 0 {
		return 0, fmt.Errorf("%s must be non-negative", key)
	}
	return window, nil
}

func runProcess(cmd *cobra.Command, args []string) error {
	logger.Info("Starting lippycat in processor mode")

	security, securityErr := cmdutil.ResolveSecurityTransport(viper.GetViper(), filterStoreFlags, "processor", true)
	if securityErr != nil {
		return securityErr
	}
	mediaConfig, err := processMediaRuleConfig(cmd)
	if err != nil {
		return err
	}

	// Build per-call PCAP config if enabled
	var pcapWriterConfig *processor.PcapWriterConfig
	if cmdutil.GetBoolConfig("processor.per_call_pcap.enabled", perCallPcapEnabled) {
		pcapWriterConfig = &processor.PcapWriterConfig{
			Enabled:         true,
			OutputDir:       cmdutil.GetStringConfig("processor.per_call_pcap.output_dir", perCallPcapDir),
			FilePattern:     cmdutil.GetStringConfig("processor.per_call_pcap.file_pattern", perCallPcapPattern),
			MaxFileSize:     100 * 1024 * 1024, // 100MB default
			MaxFilesPerCall: 10,
			MaxIdle:         viper.GetDuration("processor.per_call_pcap.max_idle"),
			MaxWriters:      cmdutil.GetIntConfig("processor.per_call_pcap.max_writers", perCallPcapMaxWriters),
			BufferSize:      4096,
			SyncInterval:    5 * time.Second,
		}
	}

	diversionWindow, err := processSIPDiversionWindow(viper.GetViper())
	if err != nil {
		return err
	}
	callCompletionMonitorConfig := &processor.CallCompletionMonitorConfig{
		ClosedCallTTL:   viper.GetDuration("processor.per_call_pcap.closed_call_ttl"),
		RetryWindow:     viper.GetDuration("processor.voip.sip_retry_window"),
		DiversionWindow: diversionWindow,
	}

	// Build auto-rotate PCAP config if enabled
	var autoRotateConfig *processor.AutoRotateConfig
	if cmdutil.GetBoolConfig("processor.auto_rotate_pcap.enabled", autoRotatePcapEnabled) {
		// Parse idle timeout
		idleTimeoutStr := cmdutil.GetStringConfig("processor.auto_rotate_pcap.idle_timeout", autoRotatePcapIdleTimeout)
		idleTimeout, err := time.ParseDuration(idleTimeoutStr)
		if err != nil {
			return fmt.Errorf("invalid auto-rotate-idle-timeout: %w", err)
		}

		// Parse max size (supports K, M, G suffixes)
		maxSizeStr := cmdutil.GetStringConfig("processor.auto_rotate_pcap.max_size", autoRotatePcapMaxSize)
		maxSize, err := cmdutil.ParseSizeString(maxSizeStr)
		if err != nil {
			return fmt.Errorf("invalid auto-rotate-max-size: %w", err)
		}

		autoRotateConfig = &processor.AutoRotateConfig{
			Enabled:      true,
			OutputDir:    cmdutil.GetStringConfig("processor.auto_rotate_pcap.output_dir", autoRotatePcapDir),
			FilePattern:  cmdutil.GetStringConfig("processor.auto_rotate_pcap.file_pattern", autoRotatePcapPattern),
			MaxIdleTime:  idleTimeout,
			MaxFileSize:  maxSize,
			MaxDuration:  1 * time.Hour,    // Fixed: 1 hour max per file
			MinDuration:  10 * time.Second, // Fixed: 10 second minimum
			BufferSize:   4096,
			SyncInterval: 5 * time.Second,
		}
	}

	// Build command executor config if commands are configured
	var commandExecutorConfig *processor.CommandExecutorConfig
	pcapCmd := cmdutil.GetStringConfig("processor.pcap_command", pcapCommand)
	voipCmd := cmdutil.GetStringConfig("processor.voip_command", voipCommand)
	tunnelingCmd := cmdutil.GetStringConfig("processor.tunneling_command", tunnelingCommand)
	if pcapCmd != "" || voipCmd != "" || tunnelingCmd != "" {
		// Parse command timeout
		timeoutStr := cmdutil.GetStringConfig("processor.command_timeout", commandTimeout)
		timeout, err := time.ParseDuration(timeoutStr)
		if err != nil {
			return fmt.Errorf("invalid command-timeout: %w", err)
		}

		commandExecutorConfig = &processor.CommandExecutorConfig{
			PcapCommand:      pcapCmd,
			VoipCommand:      voipCmd,
			TunnelingCommand: tunnelingCmd,
			Timeout:          timeout,
			Concurrency:      cmdutil.GetIntConfig("processor.command_concurrency", commandConcurrency),
		}
	}

	// Parse tunneling debounce duration
	var tunnelingDebounceDuration time.Duration
	tunnelingDebounceStr := cmdutil.GetStringConfig("processor.tunneling_debounce", tunnelingDebounce)
	if tunnelingDebounceStr != "" {
		var err error
		tunnelingDebounceDuration, err = time.ParseDuration(tunnelingDebounceStr)
		if err != nil {
			return fmt.Errorf("invalid tunneling-debounce: %w", err)
		}
	}

	// Build auth config if enabled
	var authConfig *auth.Config
	if cmdutil.GetBoolConfig("security.api_keys.enabled", apiKeyAuthEnabled) {
		// Load API keys from config file
		var apiKeys []auth.APIKey
		if err := viper.UnmarshalKey("security.api_keys.keys", &apiKeys); err != nil {
			return fmt.Errorf("failed to load API keys from config: %w", err)
		}

		if len(apiKeys) == 0 {
			return fmt.Errorf("API key authentication enabled but no keys configured (add security.api_keys.keys to config file)")
		}

		authConfig = &auth.Config{
			Enabled: true,
			APIKeys: apiKeys,
		}

		logger.Info("API key authentication configured",
			"num_keys", len(apiKeys),
			"source", "config file")
	}

	// Build TLS keylog config if output directory is specified
	var tlsKeylogConfig *processor.TLSKeylogWriterConfig
	keylogDir := cmdutil.GetStringConfig("processor.tls_keylog.output_dir", tlsKeylogDir)
	if keylogDir != "" {
		tlsKeylogConfig = &processor.TLSKeylogWriterConfig{
			OutputDir:   keylogDir,
			FilePattern: "session_{timestamp}.keys",
			MaxEntries:  10000,
			SessionTTL:  time.Hour,
		}
		logger.Info("TLS keylog writing enabled", "output_dir", keylogDir)
	}

	// Get configuration (flags override config file)
	eventconfig.Bind(cmd.Flags())
	config := processor.Config{
		EventAnalysis:  eventconfig.FromViper(viper.GetViper()),
		EventQueueSize: cmdutil.GetIntConfig("events.queue_size", structuredLogFlags.EventQueueSize),
		LogConfig: &processor.StructuredLogConfig{
			Enabled:   cmdutil.GetStringConfig("logs.dir", structuredLogFlags.Directory) != "" || viper.GetBool("logs.enabled"),
			Directory: cmdutil.GetStringConfig("logs.dir", structuredLogFlags.Directory), Format: cmdutil.GetStringConfig("logs.format", structuredLogFlags.Format),
			Streams: viper.GetStringSlice("logs.streams"), RotateInterval: viper.GetDuration("logs.rotate_interval"),
			QueueSize: cmdutil.GetIntConfig("logs.queue_size", structuredLogFlags.QueueSize), EmitStage: cmdutil.GetStringConfig("logs.emit_stage", structuredLogFlags.EmitStage),
			PostRotateCommand:       cmdutil.GetStringConfig("logs.post_rotate_command", structuredLogFlags.PostRotateCommand),
			EventDropPolicy:         cmdutil.GetStringConfig("events.drop_policy", structuredLogFlags.EventDropPolicy),
			IncludeHTTPHeaders:      cmdutil.GetBoolConfig("logs.include_http_headers", structuredLogFlags.IncludeHTTPHeaders),
			IncludeEmailBodyPreview: cmdutil.GetBoolConfig("logs.include_email_body_preview", structuredLogFlags.IncludeEmailBodyPreview),
			ExtractFiles:            cmdutil.GetBoolConfig("files.extract", structuredLogFlags.ExtractFiles), ExtractionDirectory: cmdutil.GetStringConfig("files.extract_dir", structuredLogFlags.ExtractionDirectory),
			FileMaxSize: viper.GetInt64("files.max_size"), FileTotalSize: viper.GetInt64("files.total_size"),
		},
		ListenAddr:                  cmdutil.GetStringConfig("processor.listen_addr", listenAddr),
		ProcessorID:                 mediaConfig.ProcessorID,
		RelayOrigins:                viper.GetStringMapStringSlice("processor.relay_origins"),
		UpstreamAddr:                cmdutil.GetStringConfig("processor.processor_addr", processorAddr),
		MaxHunters:                  cmdutil.GetIntConfig("processor.max_hunters", maxHunters),
		MaxSubscribers:              cmdutil.GetIntConfig("processor.max_subscribers", maxSubscribers),
		EventAllowSensitiveFields:   cmdutil.GetBoolConfig("processor.events.allow_sensitive_fields", eventAllowSensitiveFields),
		EventAllowFileMetadata:      cmdutil.GetBoolConfig("processor.events.allow_file_metadata", eventAllowFileMetadata),
		EventIngressProfile:         normalizeEventProfile(viper.GetString("processor.events.ingress.profile")),
		EventIngressWALDirectory:    cmdutil.GetStringConfig("processor.events.ingress.wal_dir", eventIngressWALDir),
		EventIngressWALMaxBytes:     viper.GetInt64("processor.events.ingress.wal_max_bytes"),
		EventIngressMaxBatchBytes:   cmdutil.GetIntConfig("processor.events.ingress.max_batch_bytes", eventIngressMaxBatchBytes),
		WriteFile:                   cmdutil.GetStringConfig("processor.write_file", writeFile),
		DisplayStats:                cmdutil.GetBoolConfig("processor.display_stats", displayStats),
		PcapWriterConfig:            pcapWriterConfig,
		AutoRotateConfig:            autoRotateConfig,
		CallCompletionMonitorConfig: callCompletionMonitorConfig,
		CommandExecutorConfig:       commandExecutorConfig,
		TunnelingThreshold:          cmdutil.GetFloat64Config("processor.tunneling_threshold", tunnelingThreshold),
		TunnelingDebounce:           tunnelingDebounceDuration,
		EnableDetection:             cmdutil.GetBoolConfig("processor.enable_detection", enableDetection),
		// TLS configuration (enabled by default unless --insecure is set)
		TLSEnabled:    !security.Insecure,
		TLSCertFile:   cmdutil.GetStringConfig("processor.tls.cert_file", tlsCertFile),
		TLSKeyFile:    cmdutil.GetStringConfig("processor.tls.key_file", tlsKeyFile),
		TLSCAFile:     cmdutil.GetStringConfig("processor.tls.ca_file", tlsCAFile),
		TLSClientAuth: security.ClientAuth,
		// API Key Authentication
		AuthConfig: authConfig,
		// Virtual interface configuration
		VirtualInterface:      cmdutil.GetBoolConfig("processor.virtual_interface", virtualInterface),
		VirtualInterfaceName:  cmdutil.GetStringConfig("processor.vif_name", virtualInterfaceName),
		VirtualInterfaceType:  cmdutil.GetStringConfig("processor.vif_type", vifType),
		VifBufferSize:         cmdutil.GetIntConfig("processor.vif_buffer_size", vifBufferSize),
		VifNetNS:              cmdutil.GetStringConfig("processor.vif_netns", vifNetNS),
		VifDropPrivilegesUser: cmdutil.GetStringConfig("processor.vif_drop_privileges", vifDropPrivileges),
		// TLS keylog configuration (for decryption support)
		TLSKeylogConfig: tlsKeylogConfig,
	}
	if err := applyProcessUpstreamConfig(cmd, &config); err != nil {
		return err
	}
	if err := applyProcessFilterStoreConfig(&config); err != nil {
		return err
	}
	if err := applyProcessEventTransportConfig(&config); err != nil {
		return err
	}

	// Apply LI configuration (only available in -tags li builds)
	if liConfig := GetLIConfig(); liConfig != nil {
		config.LIEnabled = liConfig.Enabled
		config.LITaskFilterDistributionScope = liConfig.TaskFilterDistributionScope
		config.LIDeliveryCaptureSourceMetadata = liConfig.DeliveryCaptureSourceMetadata
		config.LIDeliveryTimestampFormat = liConfig.DeliveryTimestampFormat
		config.LIIRIPolicyProfileFile = liConfig.IRIPolicyProfileFile
		config.LIDeliveryMatchedTargetFormat = liConfig.DeliveryMatchedTargetFormat
		config.LICallCorrelation = liConfig.CallCorrelation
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
		config.LIDeliveryQueueSize = liConfig.DeliveryQueueSize
		config.LIDeliveryX2QueueSize = liConfig.DeliveryX2QueueSize
		config.LIDeliveryX3QueueSize = liConfig.DeliveryX3QueueSize
		config.LIDeliveryX2QueueBytes = liConfig.DeliveryX2QueueBytes
		config.LIDeliveryX3QueueBytes = liConfig.DeliveryX3QueueBytes
		config.LIDeliveryX3MaxAge = liConfig.DeliveryX3MaxAge
		config.LIDeliveryMemoryBudgetBytes = liConfig.DeliveryMemoryBudgetBytes
		config.LIDeliveryX2SpoolDir = liConfig.DeliveryX2SpoolDir
		config.LIDeliveryX2SpoolMaxBytes = liConfig.DeliveryX2SpoolMaxBytes
		config.LIDeliveryX2SpoolKeyFile = liConfig.DeliveryX2SpoolKeyFile
		config.LIDeliveryX2SpoolKeyID = liConfig.DeliveryX2SpoolKeyID
		config.LIDeliveryX2SpoolLegacyKeyID = liConfig.DeliveryX2SpoolLegacyKeyID
		config.LIDeliveryX2SpoolReadKeys = liConfig.DeliveryX2SpoolReadKeys
		config.LIDeliveryX2SpoolReplayPolicy = liConfig.DeliveryX2SpoolReplayPolicy
		config.LIDeliveryX2SpoolReplayManifest = liConfig.DeliveryX2SpoolReplayManifest
		config.LIDeliveryX2SpoolExportManifest = liConfig.DeliveryX2SpoolExportManifest
		config.LIDeliveryX3SpoolDir = liConfig.DeliveryX3SpoolDir
		config.LIDeliveryX3SpoolMaxBytes = liConfig.DeliveryX3SpoolMaxBytes
		config.LIDeliveryX3SpoolKeyFile = liConfig.DeliveryX3SpoolKeyFile
		config.LIDeliveryX3SpoolKeyID = liConfig.DeliveryX3SpoolKeyID
		config.LIDeliveryX3SpoolReadKeys = liConfig.DeliveryX3SpoolReadKeys
		config.LIDeliveryX3SpoolReplayPolicy = liConfig.DeliveryX3SpoolReplayPolicy
		config.LIDeliveryX3SpoolReplayManifest = liConfig.DeliveryX3SpoolReplayManifest
		config.LIDeliveryX3SpoolExportManifest = liConfig.DeliveryX3SpoolExportManifest
		config.LIDeliverySendTimeout = liConfig.DeliverySendTimeout
		config.LIDeliveryInitialBackoff = liConfig.DeliveryInitialBackoff
		config.LIDeliveryMaxBackoff = liConfig.DeliveryMaxBackoff
		config.LIDeliveryKeepAliveIdle = liConfig.DeliveryKeepAliveIdle
		config.LIDeliveryKeepAliveInterval = liConfig.DeliveryKeepAliveInterval
		config.LIDeliveryKeepAliveCount = liConfig.DeliveryKeepAliveCount
		config.LIDeliveryX2KeepaliveEnabled = liConfig.DeliveryX2KeepaliveEnabled
		config.LIDeliveryX2KeepaliveTimeP1 = liConfig.DeliveryX2KeepaliveTimeP1
		config.LIDeliveryX2KeepaliveTimeP2 = liConfig.DeliveryX2KeepaliveTimeP2
		config.LIDeliveryX3KeepaliveEnabled = liConfig.DeliveryX3KeepaliveEnabled
		config.LIDeliveryX3KeepaliveTimeP1 = liConfig.DeliveryX3KeepaliveTimeP1
		config.LIDeliveryX3KeepaliveTimeP2 = liConfig.DeliveryX3KeepaliveTimeP2
		config.LIDeliveryX2AcknowledgeInboundKeepalive = liConfig.DeliveryX2AcknowledgeInboundKeepalive
		config.LIDeliveryX3AcknowledgeInboundKeepalive = liConfig.DeliveryX3AcknowledgeInboundKeepalive
		config.LIDeliveryShutdownTimeout = liConfig.DeliveryShutdownTimeout
		config.LIADMFSyncOnStartup = liConfig.ADMFSyncOnStartup
		config.LIADMFSyncTimeout = liConfig.ADMFSyncTimeout
		config.LIADMFReconcileInterval = liConfig.ADMFReconcileInterval
		config.LIADMFCompleteTaskContract = liConfig.ADMFCompleteTaskContract
		config.LIStateFile = liConfig.StateFile
		config.LIStateKeys = liConfig.StateKeys
	}

	// Validate TLS configuration: cert and key required when TLS is enabled
	if config.TLSEnabled && (config.TLSCertFile == "" || config.TLSKeyFile == "") {
		return fmt.Errorf("TLS enabled but certificate/key not provided\n\n" +
			"For TLS connections, provide certificate and key:\n" +
			"  --tls-cert=/path/to/server.crt --tls-key=/path/to/server.key\n" +
			"Or disable TLS entirely (NOT RECOMMENDED): --insecure")
	}

	// Display security banner
	if !config.TLSEnabled {
		logger.Warn("═══════════════════════════════════════════════════════════")
		logger.Warn("  SECURITY WARNING: TLS ENCRYPTION DISABLED")
		logger.Warn("  Server will accept UNENCRYPTED hunter connections")
		logger.Warn("  This mode should ONLY be used in trusted networks")
		logger.Warn("  Enable TLS: --tls-cert=server.crt --tls-key=server.key")
		logger.Warn("═══════════════════════════════════════════════════════════")
	} else {
		authMode := "Server TLS"
		if config.TLSClientAuth {
			authMode = "Mutual TLS (client certs required)"
		}
		logger.Info("═══════════════════════════════════════════════════════════")
		logger.Info("  Security: TLS ENABLED ✓")
		logger.Info("  Authentication mode: " + authMode)
		logger.Info("  All hunter connections will be encrypted")
		logger.Info("═══════════════════════════════════════════════════════════")
	}

	// Set default processor ID to hostname if not specified
	if config.ProcessorID == "" {
		hostname, err := os.Hostname()
		if err != nil {
			return fmt.Errorf("failed to get hostname: %w", err)
		}
		config.ProcessorID = hostname
	}

	// Validate configuration
	if config.ListenAddr == "" {
		return fmt.Errorf("listen address is required")
	}

	mode := "standalone"
	if config.UpstreamAddr != "" || len(config.UpstreamProcessors) > 0 {
		mode = "hierarchical"
	}

	logger.Info("Processor configuration",
		"processor_id", config.ProcessorID,
		"mode", mode,
		"listen", config.ListenAddr,
		"upstream_candidates", config.UpstreamProcessors,
		"max_hunters", config.MaxHunters,
		"write_file", config.WriteFile,
		"enable_detection", config.EnableDetection)

	// Create processor instance
	if config.EventIngressProfile != "reliable" && config.EventIngressProfile != "memory_only" {
		return fmt.Errorf("invalid event ingress profile %q: must be reliable or memory-only", config.EventIngressProfile)
	}
	if config.EventIngressProfile == "reliable" && config.EventIngressWALDirectory == "" {
		return fmt.Errorf("reliable event ingress requires --event-ingress-wal-dir")
	}
	if config.EventIngressWALMaxBytes < 0 || config.EventIngressMaxBatchBytes < protoadapter.MaxEncodedBatchBytes {
		return fmt.Errorf("event ingress WAL bytes must be non-negative and max batch bytes must be at least %d", protoadapter.MaxEncodedBatchBytes)
	}
	if err := applyLICallCorrelationConfig(&config); err != nil {
		return err
	}
	if err := applyLIStoreKeyConfig(cmd, &config); err != nil {
		return err
	}
	if err := applyRADIUSLIConfig(cmd, &config); err != nil {
		return err
	}
	if err := viper.UnmarshalKey("processor.packets.receiver", &config.PacketCustody); err != nil {
		return fmt.Errorf("decode raw packet custody: %w", err)
	}
	config.MediaRules = mediaConfig
	if err := viper.UnmarshalKey("processor.packet_dedup", &config.PacketDedup); err != nil {
		return fmt.Errorf("decode packet duplicate suppression: %w", err)
	}
	if err := viper.UnmarshalKey("li.handover", &config.LIHandover); err != nil {
		return fmt.Errorf("decode LI handover policy: %w", err)
	}
	p, err := processor.New(config)
	if err != nil {
		return fmt.Errorf("failed to create processor: %w", err)
	}

	// Set up context with cancellation
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Handle signals for graceful shutdown
	cleanup := signals.SetupHandler(ctx, cancel)
	defer cleanup()

	// Start processor in background
	errChan := make(chan error, constants.ErrorChannelBuffer)
	go func() {
		if err := p.Start(ctx); err != nil {
			errChan <- err
		}
	}()

	logger.Info("Processor started successfully",
		"listen", config.ListenAddr,
		"mode", mode)

	// Optionally start stats display
	var statsTicker *time.Ticker
	if config.DisplayStats {
		statsTicker = time.NewTicker(5 * time.Second)
		defer statsTicker.Stop()

		go func() {
			for range statsTicker.C {
				stats := p.GetStats()
				logger.Info("Processor stats",
					"hunters_connected", stats.TotalHunters,
					"hunters_healthy", stats.HealthyHunters,
					"hunters_warning", stats.WarningHunters,
					"hunters_error", stats.ErrorHunters,
					"packets_received", stats.TotalPacketsReceived,
					"packets_forwarded", stats.TotalPacketsForwarded,
					"active_filters", stats.TotalFilters)
			}
		}()
	}

	// Wait for shutdown signal or error
	select {
	case <-ctx.Done():
		// Signal received, give some time for graceful shutdown
		time.Sleep(constants.GracefulShutdownTimeout)
	case err := <-errChan:
		logger.Error("Processor failed", "error", err)
		return err
	}

	logger.Info("Processor stopped")
	return nil
}

func normalizeEventProfile(profile string) string {
	return strings.ReplaceAll(strings.ToLower(profile), "-", "_")
}

func applyProcessEventTransportConfig(config *processor.Config) error {
	var err error
	config.UpstreamEventDestinationAccess, err = cmdutil.ResolveEventDestinationAccess(viper.GetViper(), eventTransportFlags, "processor")
	if err != nil {
		return err
	}
	config.UpstreamEventDestination, err = cmdutil.ResolveEventDestination(viper.GetViper(), eventTransportFlags, "processor")
	if err != nil {
		return err
	}
	config.EventDestinationID, err = cmdutil.ResolveEventIngressDestination(viper.GetViper(), eventTransportFlags, "processor")
	if err != nil {
		return err
	}
	config.UpstreamForwardMode = strings.ToLower(viper.GetString("processor.forward_mode"))
	config.UpstreamEventFallbackToPackets = viper.GetBool("processor.events.fallback_to_packets")
	config.UpstreamEventDeliveryProfile = normalizeEventProfile(viper.GetString("processor.events.delivery_profile"))
	config.UpstreamEventSpoolDirectory = viper.GetString("processor.events.spool.dir")
	config.UpstreamEventSpoolMaxBytes = viper.GetUint64("processor.events.spool.max_bytes")
	config.UpstreamEventSpoolMaxAge = viper.GetDuration("processor.events.spool.max_age")
	config.UpstreamEventSpoolExhaustionPolicy = strings.ToLower(viper.GetString("processor.events.spool.exhaustion_policy"))
	return validateProcessEventTransportConfig(*config)
}

func validateProcessEventTransportConfig(config processor.Config) error {
	if config.UpstreamForwardMode != "packets" && config.UpstreamForwardMode != "events" {
		return fmt.Errorf("invalid forward mode %q: must be packets or events", config.UpstreamForwardMode)
	}
	if config.UpstreamEventDeliveryProfile != "reliable" && config.UpstreamEventDeliveryProfile != "memory_only" {
		return fmt.Errorf("invalid event delivery profile %q: must be reliable or memory-only", config.UpstreamEventDeliveryProfile)
	}
	if config.UpstreamEventFallbackToPackets && config.UpstreamForwardMode != "events" {
		return fmt.Errorf("event fallback to packets is only valid with --forward-mode=events")
	}
	if config.UpstreamEventSpoolExhaustionPolicy != "drop_oldest" && config.UpstreamEventSpoolExhaustionPolicy != "drop_new" {
		return fmt.Errorf("invalid event spool exhaustion policy %q: must be drop_oldest or drop_new", config.UpstreamEventSpoolExhaustionPolicy)
	}
	if config.UpstreamForwardMode == "events" && config.UpstreamEventDeliveryProfile == "reliable" && config.UpstreamEventSpoolDirectory == "" {
		return fmt.Errorf("reliable upstream event delivery requires a non-empty event spool directory")
	}
	return nil
}
