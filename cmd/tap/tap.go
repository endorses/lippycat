//go:build tap || all

// Package tap implements the standalone capture command that combines local packet capture
// with full processor capabilities (PCAP writing, TUI serving, upstream forwarding).
package tap

import (
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/sipretentionconfig"
	"math"
	"time"

	"github.com/endorses/lippycat/internal/pkg/auth"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/debugserver"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/logflags"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/endorses/lippycat/internal/pkg/radiusconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// TapCmd is the root command for standalone tap mode.
var TapCmd = &cobra.Command{
	Use:   "tap",
	Short: "Standalone capture with full processor capabilities",
	Long: `Run lippycat in standalone tap mode.

Tap mode combines local packet capture with full processor capabilities:
- Captures packets from local network interfaces (like hunters)
- Provides management gRPC API for TUI connections (like processors)
- Writes PCAP files (unified, per-call, auto-rotating)
- Supports upstream forwarding in hierarchical mode
- No separate hunter/processor required

This is ideal for single-machine deployments where you want the full
power of the processor without the distributed architecture.

TLS is enabled by default. Use --insecure for local testing without TLS.

Examples:
  # Basic tap (insecure, local testing only)
  lc tap --interface eth0 --insecure

  # Tap with auto-rotating PCAP (insecure, local testing)
  lc tap -i eth0 --auto-rotate-pcap --auto-rotate-pcap-dir /var/pcaps --insecure

  # Tap with upstream forwarding (hierarchical mode)
  lc tap -i eth0 --processor central-processor:55555 --tls-ca ca.crt

  # Tap with TUI serving (secure)
  lc tap -i eth0 --listen 0.0.0.0:55555 --tls-cert server.crt --tls-key server.key

  # VoIP capture with per-call PCAP (use 'tap voip' subcommand)
  lc tap voip -i eth0 --per-call-pcap --per-call-pcap-dir /var/pcaps --insecure

  # Lawful Interception (requires -tags li build)
  lc tap -i eth0 --tls-cert server.crt --tls-key server.key \
    --li-enabled \
    --li-x1-listen :8443 \
    --li-x1-tls-cert x1-server.crt --li-x1-tls-key x1-server.key \
    --li-delivery-tls-cert delivery.crt --li-delivery-tls-key delivery.key`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) (runErr error) {
		defer func() {
			if runErr != nil {
				clearTapSMS(cmd)
				radiusconfig.ClearPrepared(cmd)
			}
		}()
		clearTapMediaAdmission(cmd)
		clearTapSMS(cmd)
		if cmd == voipTapCmd {
			if err := prepareTapVoIPCommand(cmd); err != nil {
				return err
			}
		}
		if cmd == emailTapCmd {
			if err := prepareTapEmailCommand(cmd); err != nil {
				return err
			}
		}
		if cmd == httpTapCmd {
			if err := prepareTapHTTPCommand(cmd); err != nil {
				return err
			}
		}
		if cmd == dnsTapCmd {
			if err := prepareTapDNSCommand(cmd); err != nil {
				return err
			}
		}
		if cmd == tlsTapCmd {
			if err := prepareTapTLSCommand(cmd); err != nil {
				return err
			}
		}
		if _, err := resolveTapCapturePayload(viper.GetViper()); err != nil {
			return err
		}
		if _, err := resolveTapForwardingPayload(viper.GetViper()); err != nil {
			return err
		}
		if err := validateTapOfflineCommand(cmd); err != nil {
			return err
		}
		if _, err := detector.ResolveLimits(viper.GetViper()); err != nil {
			return err
		}
		if cmd == voipTapCmd {
			if _, err := sipretentionconfig.Read(viper.GetViper()); err != nil {
				return err
			}
		}
		if err := bindTapResourceSettings(viper.GetViper(), filterStoreFlags); err != nil {
			return err
		}
		if _, err := resolveTapResourcesFrom(viper.GetViper(), filterStoreFlags, source.LocalSourceConfig{}); err != nil {
			return err
		}
		if err := capture.ValidateIPDefragConfig(); err != nil {
			return err
		}
		if _, err := cmdutil.ResolveSecurityTransport(viper.GetViper(), filterStoreFlags, "tap", true); err != nil {
			return err
		}
		if _, err := resolveTapSIPPriorityConfig(viper.GetViper(), filterStoreFlags); err != nil {
			return err
		}
		protocol := protocolcatalog.MustLookup("generic")
		if cmd.Name() != "tap" {
			protocol = protocolcatalog.MustLookup(cmd.Name())
		}
		if _, err := resolveTapGPUConfig(protocol); err != nil {
			return err
		}
		files, _, err := resolveTapOfflineSource()
		if err != nil {
			return err
		}
		if len(files) == 0 {
			if _, err := resolveTapInterfaces(); err != nil {
				return err
			}
		}
		if err := validateTapSecurity(cmd); err != nil {
			return err
		}
		if _, _, err := hunterconfig.TapEventSpoolAge.Resolve(viper.GetViper(), eventTransportFlags); err != nil {
			return err
		}
		if _, err := tapEventSpoolBytesSetting.Resolve(viper.GetViper(), eventTransportFlags); err != nil {
			return err
		}
		if _, _, err := resolveTapEventIngressLimits(); err != nil {
			return err
		}
		if err := prepareTapEventTransport(cmd); err != nil {
			return err
		}
		if err := prepareTapMediaRuleSettings(cmd); err != nil {
			return err
		}
		if err := prepareTapPacketDedup(cmd); err != nil {
			return err
		}
		debugAddress, err := tapDebugListenSetting.Resolve(viper.GetViper(), filterStoreFlags)
		if err != nil {
			return err
		}
		allowDebugNonLoopback, err := tapDebugAccessSetting.Resolve(viper.GetViper(), filterStoreFlags)
		if err != nil {
			return err
		}
		if cmd.Name() == "voip" {
			if err := prepareTapMediaAdmission(cmd); err != nil {
				return err
			}
			if err := prepareTapSMS(cmd); err != nil {
				return err
			}
		}
		if protocol.Name == "radius" {
			if err := radiusconfig.Prepare(cmd, viper.GetViper()); err != nil {
				return err
			}
		}
		if err := debugserver.StartPprofFromConfig(debugAddress, allowDebugNonLoopback); err != nil {
			clearTapMediaAdmission(cmd)
			clearTapSMS(cmd)
			return err
		}
		// Handle deprecated --tap-id flag migration to --id
		if cmd.Flags().Changed("tap-id") {
			if cmd.Flags().Changed("id") {
				return fmt.Errorf("cannot use both --tap-id (deprecated) and --id; use --id only")
			}
			tapID = tapIDDeprecated
			logger.Warn("--tap-id is deprecated, use --id instead")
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
	RunE: runTap,
}

var (
	// Capture flags (from hunter)
	interfaces     []string
	bpfFilter      string
	promiscuous    bool
	snaplen        int
	pcapBufferSize int
	bufferSize     int
	sipBufferSize  int
	batchSize      int
	batchTimeout   int

	// Management interface flags
	listenAddr                string
	tapID                     string // renamed from tap-id, now --id
	tapIDDeprecated           string // deprecated, use tapID
	maxHunters                int
	maxSubscribers            int
	eventAllowSensitiveFields bool
	eventAllowFileMetadata    bool

	// Upstream forwarding (renamed from --upstream to --processor)
	processorAddr              string
	upstreamAddrDeprecated     string // deprecated, use processorAddr
	forwardMode                string
	eventFallbackToPackets     bool
	eventDeliveryProfile       string
	eventSpoolDir              string
	eventSpoolMaxBytes         uint64
	eventSpoolMaxAge           time.Duration
	eventSpoolExhaustionPolicy string
	eventIngressProfile        string
	eventIngressWALDir         string
	eventIngressWALMaxBytes    int64
	eventIngressMaxBatchBytes  int

	// PCAP flags
	writeFile string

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

	// Command hook flags (general)
	pcapCommand        string
	voipCommand        string
	commandTimeout     string
	commandConcurrency int

	// Statistics display
	displayStats bool

	// Protocol detection
	enableDetection bool

	// Filter persistence
	filterFile string

	// TLS flags (for management interface)
	// Note: TLS is enabled by default unless --insecure is set
	tlsCertFile   string
	tlsKeyFile    string
	tlsCAFile     string
	tlsClientAuth bool

	// API Key Authentication
	apiKeyAuthEnabled bool

	// Security flags
	insecureAllowed bool

	// Filter policy
	noFilterPolicy string

	// TLS keylog (for decryption support)
	tlsKeylogDir string

	// ESP-NULL decapsulation flags
	espNull      bool
	espHeuristic bool
	espICVSize   int
	// Debug/pprof flags
	debugListen           string
	debugAllowNonLoopback bool
	structuredLogFlags    logflags.Values
)

var tapEventFallbackSetting = cmdutil.BoolSetting{
	Key: "tap.events.fallback_to_packets", Flag: "event-fallback-to-packets",
	Environment: "LIPPYCAT_TAP_EVENTS_FALLBACK_TO_PACKETS", EnvironmentPrefix: "LIPPYCAT",
}

var tapDebugListenSetting = cmdutil.StringSetting{
	Key: "tap.debug_listen", Flag: "debug-listen",
	Environment: "LIPPYCAT_TAP_DEBUG_LISTEN", EnvironmentPrefix: "LIPPYCAT",
}

var tapDebugAccessSetting = cmdutil.BoolSetting{
	Key: "tap.debug_allow_non_loopback", Flag: "debug-allow-non-loopback",
	Environment: "LIPPYCAT_TAP_DEBUG_ALLOW_NON_LOOPBACK", EnvironmentPrefix: "LIPPYCAT",
}

var tapEventSpoolBytesSetting = cmdutil.Uint64Setting{
	Key: "tap.events.spool.max_bytes", Flag: "event-spool-max-bytes",
	Environment: "LIPPYCAT_TAP_EVENTS_SPOOL_MAX_BYTES", EnvironmentPrefix: "LIPPYCAT", Default: 1 << 30,
}

var tapEventIngressWALBytes = cmdutil.Uint64Setting{
	Key: "tap.events.ingress.wal_max_bytes", Flag: "event-ingress-wal-max-bytes",
	Environment: "LIPPYCAT_TAP_EVENTS_INGRESS_WAL_MAX_BYTES", EnvironmentPrefix: "LIPPYCAT", Default: 1 << 30, Max: math.MaxInt64,
}

var tapEventIngressBatchBytes = cmdutil.Uint64Setting{
	Key: "tap.events.ingress.max_batch_bytes", Flag: "event-ingress-max-batch-bytes",
	Environment: "LIPPYCAT_TAP_EVENTS_INGRESS_MAX_BATCH_BYTES", EnvironmentPrefix: "LIPPYCAT", Default: protoadapter.MaxEncodedBatchBytes, Max: math.MaxInt,
}

var eventTransportFlags *pflag.FlagSet

func init() {
	eventTransportFlags = TapCmd.PersistentFlags()
	cmdutil.InstallSecurityFlagErrors(TapCmd)
	cmdutil.InstallUint64CountFlagErrors(TapCmd)
	installTapSIPPriorityFlagErrors(TapCmd)
	registerTapSIPPriorityFlags(TapCmd.PersistentFlags())
	if err := bindTapSIPPrioritySettings(viper.GetViper(), TapCmd.PersistentFlags()); err != nil {
		panic(err)
	}
	_ = viper.BindEnv("tap.tls.client_auth", "LIPPYCAT_TAP_TLS_CLIENT_AUTH")
	_ = viper.BindEnv("tap.insecure", "LIPPYCAT_TAP_INSECURE")
	// ============================================================
	// Capture Configuration (persistent for voip subcommand)
	// ============================================================
	TapCmd.PersistentFlags().StringSliceVarP(&interfaces, "interface", "i", []string{"any"}, "Network interfaces to capture (comma-separated)")
	TapCmd.PersistentFlags().StringVarP(&bpfFilter, "filter", "f", "", "BPF filter expression")
	TapCmd.PersistentFlags().BoolVarP(&promiscuous, "promisc", "p", false, "Enable promiscuous mode")
	TapCmd.PersistentFlags().Bool("replay-pace", false, "Pace offline replay by capture timestamp gaps (cancellable; requires --read-file)")
	tapOfflineReaderSettings.RegisterFlags(TapCmd.PersistentFlags())
	var replayCount uint64
	cmdutil.RegisterUint64CountFlag(TapCmd.PersistentFlags(), &replayCount, tapOfflinePassesSetting, "", "Total finite source-order file passes (positive integer; requires --read-file)")
	cmdutil.WrapBoolFlag(TapCmd.PersistentFlags().Lookup("replay-pace"), tapOfflinePaceSetting)
	TapCmd.PersistentFlags().StringArray("read-file", nil, "Read a capture file once in argument order (repeat for multiple files)")
	_ = viper.BindPFlag("tap.offline.files", TapCmd.PersistentFlags().Lookup("read-file"))
	_ = viper.BindEnv("tap.offline.files", "LIPPYCAT_TAP_OFFLINE_FILES")
	cmdutil.RegisterCountFlag(TapCmd.PersistentFlags(), &snaplen, tapSnaplenSetting, "", "Captured bytes per packet (1..1048576; unsupported requests fail)")
	cmdutil.RegisterCountFlag(TapCmd.PersistentFlags(), &pcapBufferSize, tapKernelBufferSetting, "", "Kernel pcap buffer size in bytes (default 16MB, increase for high-traffic interfaces)")
	var capturePayloadBytes uint64
	cmdutil.RegisterUint64CountFlag(TapCmd.PersistentFlags(), &capturePayloadBytes, tapCapturePayloadSetting, "", "Retained capture input bytes shared across all sources (positive decimal)")
	cmdutil.RegisterCountFlag(TapCmd.PersistentFlags(), &bufferSize, tapBufferSetting, "b", "Packet buffer size")
	cmdutil.RegisterCountFlag(TapCmd.PersistentFlags(), &sipBufferSize, tapSIPSetting, "", "SIP priority buffer size (0 = match packet buffer size)")
	cmdutil.RegisterCountFlag(TapCmd.PersistentFlags(), &batchSize, tapBatchSetting, "", "Packets per batch")
	cmdutil.RegisterCountFlag(TapCmd.PersistentFlags(), &batchTimeout, tapBatchTimeoutSetting, "", "Batch timeout in milliseconds")

	// ESP-NULL Decapsulation (persistent for voip subcommand)
	TapCmd.PersistentFlags().BoolVar(&espNull, "esp-null", false, "Assume all ESP traffic is NULL-encrypted (skip content heuristics)")
	TapCmd.PersistentFlags().BoolVar(&espHeuristic, "esp-heuristic", false, "Detect ESP-NULL traffic by sniffing payload content (off by default)")
	TapCmd.PersistentFlags().IntVar(&espICVSize, "esp-icv-size", -1, "ESP ICV size in bytes (0, 8, 12, 16; -1 = auto-detect). Requires --esp-null")

	// ============================================================
	// Management Interface Configuration (persistent for voip subcommand)
	// ============================================================
	TapCmd.PersistentFlags().StringVarP(&listenAddr, "listen", "l", fmt.Sprintf(":%d", constants.DefaultGRPCPort), "Listen address for TUI connections (host:port)")
	// --id is the new flag, --tap-id is deprecated
	TapCmd.PersistentFlags().StringVarP(&tapID, "id", "I", "", "Unique tap identifier (default: hostname)")
	TapCmd.PersistentFlags().StringVar(&tapIDDeprecated, "tap-id", "", "")
	TapCmd.PersistentFlags().Lookup("tap-id").Deprecated = "use --id instead"
	TapCmd.PersistentFlags().Lookup("tap-id").Hidden = true
	TapCmd.PersistentFlags().IntVar(&maxHunters, "max-hunters", 0, "Maximum concurrent hunter connections (0 = unlimited)")
	TapCmd.PersistentFlags().IntVar(&maxSubscribers, "max-subscribers", constants.DefaultMaxSubscribers, "Maximum concurrent TUI subscribers (0 = unlimited)")
	TapCmd.PersistentFlags().BoolVar(&eventAllowSensitiveFields, "event-allow-sensitive-fields", false, "Allow event subscribers to request sensitive HTTP, SMTP, and file fields")
	TapCmd.PersistentFlags().BoolVar(&eventAllowFileMetadata, "event-allow-file-metadata", false, "Allow event subscribers to request file metadata (never file content)")

	// Upstream forwarding (--processor is the new name, --upstream is deprecated)
	TapCmd.PersistentFlags().StringVarP(&processorAddr, "processor", "P", "", "Upstream processor address for hierarchical mode (host:port)")
	failover.Register(TapCmd.PersistentFlags(), viper.GetViper(), "tap")
	TapCmd.PersistentFlags().StringVar(&upstreamAddrDeprecated, "upstream", "", "")
	TapCmd.PersistentFlags().Lookup("upstream").Deprecated = "use --processor instead"
	TapCmd.PersistentFlags().Lookup("upstream").Hidden = true
	TapCmd.PersistentFlags().StringVar(&forwardMode, tapForwardModeSetting.Flag, tapForwardModeSetting.Default, "Upstream forwarding mode: packets or events")
	cmdutil.RegisterBoolFlag(TapCmd.PersistentFlags(), &eventFallbackToPackets, tapEventFallbackSetting, "", "Allow an event-mode upstream session to visibly fall back to packet forwarding when negotiation fails")
	TapCmd.PersistentFlags().StringVar(&eventDeliveryProfile, tapEventDeliverySetting.Flag, tapEventDeliverySetting.Default, "Upstream event delivery profile: reliable or memory-only")
	TapCmd.PersistentFlags().String("event-destination-id", "", "Logical immediate receiver for event custody")
	TapCmd.PersistentFlags().String("event-destination-access", "enabled", "Upstream event destination access: enabled or blocked (explicit enable requires authenticated Open)")
	TapCmd.PersistentFlags().String("event-trusted-cert", "", "PEM certificate pinning the event receiver public key")
	TapCmd.PersistentFlags().String("event-ingress-destination-id", "", "Logical event custody identity served by this node")
	TapCmd.PersistentFlags().StringVar(&eventSpoolDir, tapEventSpoolDirSetting.Flag, tapEventSpoolDirSetting.Default, "Crash-recoverable upstream event spool directory")
	cmdutil.RegisterUint64CountFlag(TapCmd.PersistentFlags(), &eventSpoolMaxBytes, tapEventSpoolBytesSetting, "", "Maximum upstream event spool size in bytes (0 = unlimited)")
	TapCmd.PersistentFlags().DurationVar(&eventSpoolMaxAge, "event-spool-max-age", hunterconfig.DefaultEventSpoolMaxAge, "Maximum age of upstream event batches in the spool (0 = unlimited)")
	TapCmd.PersistentFlags().StringVar(&eventSpoolExhaustionPolicy, tapEventExhaustionSetting.Flag, tapEventExhaustionSetting.Default, "Upstream event spool exhaustion policy: drop_oldest or drop_new")
	TapCmd.PersistentFlags().StringVar(&eventIngressProfile, tapEventIngressProfileSetting.Flag, tapEventIngressProfileSetting.Default, "Event ingestion acknowledgement profile: reliable or memory-only")
	TapCmd.PersistentFlags().StringVar(&eventIngressWALDir, tapEventWALDirSetting.Flag, tapEventWALDirSetting.Default, "Event ingress WAL directory (required for reliable profile)")
	TapCmd.PersistentFlags().Int64Var(&eventIngressWALMaxBytes, tapEventIngressWALBytes.Flag, int64(tapEventIngressWALBytes.Default), "Maximum event ingress WAL size in bytes")
	TapCmd.PersistentFlags().IntVar(&eventIngressMaxBatchBytes, tapEventIngressBatchBytes.Flag, int(tapEventIngressBatchBytes.Default), "Maximum accepted event batch size in bytes")

	// ============================================================
	// PCAP Writing Configuration (persistent for voip subcommand)
	// ============================================================
	TapCmd.PersistentFlags().StringVarP(&writeFile, "write-file", "w", "", "Write received packets to PCAP file")

	// Auto-rotate PCAP (non-VoIP)
	TapCmd.PersistentFlags().BoolVar(&autoRotatePcapEnabled, "auto-rotate-pcap", false, "Enable auto-rotating PCAP writing for non-VoIP traffic")
	TapCmd.PersistentFlags().StringVar(&autoRotatePcapDir, "auto-rotate-pcap-dir", "./auto-rotate-pcaps", "Directory for auto-rotating PCAP files")
	TapCmd.PersistentFlags().StringVar(&autoRotatePcapPattern, "auto-rotate-pcap-pattern", "{timestamp}.pcap", "Filename pattern for auto-rotating PCAP files")
	TapCmd.PersistentFlags().StringVar(&autoRotatePcapIdleTimeout, "auto-rotate-idle-timeout", "30s", "Close PCAP file after this idle time")
	TapCmd.PersistentFlags().StringVar(&autoRotatePcapMaxSize, "auto-rotate-max-size", "100M", "Maximum PCAP file size before rotation")

	// ============================================================
	// Virtual Interface Configuration (persistent for voip subcommand)
	// ============================================================
	TapCmd.PersistentFlags().BoolVarP(&virtualInterface, "virtual-interface", "V", false, "Enable virtual network interface for packet injection")
	TapCmd.PersistentFlags().StringVar(&virtualInterfaceName, "vif-name", "lc0", "Virtual interface name")
	TapCmd.PersistentFlags().StringVar(&vifType, "vif-type", "tap", "Virtual interface type: tap or tun")
	TapCmd.PersistentFlags().IntVar(&vifBufferSize, "vif-buffer-size", 65536, "Injection queue buffer size")
	TapCmd.PersistentFlags().StringVar(&vifNetNS, "vif-netns", "", "Network namespace for interface isolation")
	TapCmd.PersistentFlags().StringVar(&vifDropPrivileges, "vif-drop-privileges", "", "Drop privileges to specified user after interface creation")

	// ============================================================
	// Command Hooks Configuration (persistent for voip subcommand)
	// ============================================================
	TapCmd.PersistentFlags().StringVar(&pcapCommand, "pcap-command", "", "Command to execute when PCAP file closes (supports %pcap% placeholder)")
	TapCmd.PersistentFlags().StringVar(&voipCommand, "voip-command", "", "Command to execute when VoIP call completes (supports %callid%, %dirname%, %caller%, %called%, %calldate%)")
	TapCmd.PersistentFlags().StringVar(&commandTimeout, "command-timeout", "30s", "Timeout for command execution")
	TapCmd.PersistentFlags().IntVar(&commandConcurrency, "command-concurrency", 10, "Maximum concurrent command executions")

	// ============================================================
	// Protocol Detection (persistent for voip subcommand)
	// ============================================================
	TapCmd.PersistentFlags().BoolVarP(&enableDetection, "detect", "d", true, "Enable protocol detection")

	// ============================================================
	// Statistics Display (persistent for voip subcommand)
	// ============================================================
	TapCmd.PersistentFlags().BoolVarP(&displayStats, "stats", "s", true, "Display statistics")

	// ============================================================
	// Filter Persistence (persistent for voip subcommand)
	// ============================================================
	TapCmd.PersistentFlags().StringVar(&filterFile, "filter-file", "", "Managed filter store path (default: ~/.config/lippycat/filters.yaml or filters.enc, selected by store mode)")
	filterStoreFlags = TapCmd.PersistentFlags()
	if err := cmdutil.RegisterFilterStoreFlags(filterStoreFlags, viper.GetViper(), "tap"); err != nil {
		panic(err)
	}

	// ============================================================
	// TLS Configuration (persistent for voip subcommand)
	// TLS is enabled by default unless --insecure is set
	// ============================================================
	TapCmd.PersistentFlags().StringVar(&tlsCertFile, "tls-cert", "", "Path to server TLS certificate")
	TapCmd.PersistentFlags().StringVar(&tlsKeyFile, "tls-key", "", "Path to server TLS key")
	TapCmd.PersistentFlags().StringVar(&tlsCAFile, "tls-ca", "", "Path to CA certificate for client verification")
	cmdutil.RegisterSecurityBoolFlag(TapCmd.PersistentFlags(), &tlsClientAuth, "tls-client-auth", "tap.tls.client_auth", "Require client certificate authentication")

	// TLS keylog flags (for decryption support)
	TapCmd.PersistentFlags().StringVar(&tlsKeylogDir, "tls-keylog-dir", "", "Directory to write TLS session keys (NSS keylog format, Wireshark-compatible)")

	// API Key Authentication (persistent for voip subcommand)
	TapCmd.PersistentFlags().BoolVar(&apiKeyAuthEnabled, "api-key-auth", false, "Enable API key authentication")

	// Security (persistent for voip subcommand)
	cmdutil.RegisterSecurityBoolFlag(TapCmd.PersistentFlags(), &insecureAllowed, "insecure", "tap.insecure", "Allow insecure connections without TLS")

	// ============================================================
	// Filter Policy Configuration (persistent for voip subcommand)
	// ============================================================
	TapCmd.PersistentFlags().StringVar(&noFilterPolicy, "no-filter-policy", "deny", "Behavior when no filters are configured: 'allow' (match all) or 'deny' (match none)")
	TapCmd.PersistentFlags().StringVar(&debugListen, tapDebugListenSetting.Flag, tapDebugListenSetting.Default, "Enable pprof debug HTTP listener on address (loopback only by default, e.g. 127.0.0.1:6060)")
	logflags.Register(TapCmd.PersistentFlags(), &structuredLogFlags, true)
	cmdutil.RegisterBoolFlag(TapCmd.PersistentFlags(), &debugAllowNonLoopback, tapDebugAccessSetting, "", "Allow pprof debug listener to bind non-loopback addresses")

	// ============================================================
	// Viper Bindings
	// ============================================================
	// Capture configuration
	_ = viper.BindPFlag("tap.interfaces", TapCmd.PersistentFlags().Lookup("interface"))
	_ = viper.BindPFlag("tap.bpf_filter", TapCmd.PersistentFlags().Lookup("filter"))
	_ = viper.BindPFlag("tap.promiscuous", TapCmd.PersistentFlags().Lookup("promisc"))
	// Also bind to "promiscuous" for pcaptypes/live.go which reads this key
	_ = viper.BindPFlag("promiscuous", TapCmd.PersistentFlags().Lookup("promisc"))
	// Bind pcap buffer size for pcaptypes/live.go which reads this key
	_ = viper.BindPFlag("tap.capture.snaplen", TapCmd.PersistentFlags().Lookup("snaplen"))
	_ = viper.BindEnv("tap.capture.snaplen", "LIPPYCAT_TAP_CAPTURE_SNAPLEN")
	_ = viper.BindPFlag("pcap_buffer_size", TapCmd.PersistentFlags().Lookup("pcap-buffer-size"))
	_ = viper.BindPFlag("tap.buffer_size", TapCmd.PersistentFlags().Lookup("buffer-size"))
	_ = viper.BindPFlag("tap.sip_buffer_size", TapCmd.PersistentFlags().Lookup("sip-buffer-size"))
	_ = viper.BindEnv("tap.sip_buffer_size", "LIPPYCAT_TAP_SIP_BUFFER_SIZE")
	_ = viper.BindPFlag("tap.batch_size", TapCmd.PersistentFlags().Lookup("batch-size"))
	_ = viper.BindPFlag("tap.batch_timeout_ms", TapCmd.PersistentFlags().Lookup("batch-timeout"))

	// ESP-NULL decapsulation
	_ = viper.BindPFlag("esp_null", TapCmd.PersistentFlags().Lookup("esp-null"))
	_ = viper.BindPFlag("esp_heuristic", TapCmd.PersistentFlags().Lookup("esp-heuristic"))
	_ = viper.BindPFlag("esp_icv_size", TapCmd.PersistentFlags().Lookup("esp-icv-size"))

	// Management interface
	_ = viper.BindPFlag("tap.listen_addr", TapCmd.PersistentFlags().Lookup("listen"))
	_ = viper.BindPFlag("tap.id", TapCmd.PersistentFlags().Lookup("id"))
	// Also bind to old key for backward compatibility with config files
	_ = viper.BindPFlag("tap.tap_id", TapCmd.PersistentFlags().Lookup("id"))
	_ = viper.BindPFlag("tap.max_hunters", TapCmd.PersistentFlags().Lookup("max-hunters"))
	_ = viper.BindPFlag("tap.max_subscribers", TapCmd.PersistentFlags().Lookup("max-subscribers"))
	_ = viper.BindPFlag("tap.events.allow_sensitive_fields", TapCmd.PersistentFlags().Lookup("event-allow-sensitive-fields"))
	_ = viper.BindPFlag("tap.events.allow_file_metadata", TapCmd.PersistentFlags().Lookup("event-allow-file-metadata"))
	_ = viper.BindPFlag("tap.processor_addr", TapCmd.PersistentFlags().Lookup("processor"))
	// Also bind to old key for backward compatibility with config files
	_ = viper.BindPFlag("tap.upstream_addr", TapCmd.PersistentFlags().Lookup("processor"))
	for _, setting := range []cmdutil.StringSetting{tapForwardModeSetting, tapEventDeliverySetting, tapEventExhaustionSetting, tapEventSpoolDirSetting, tapEventIngressProfileSetting, tapEventWALDirSetting} {
		if err := viper.BindPFlag(setting.Key, eventTransportFlags.Lookup(setting.Flag)); err != nil {
			panic(err)
		}
		if err := viper.BindEnv(setting.Key, setting.Environment); err != nil {
			panic(err)
		}
	}
	if err := viper.BindPFlag(tapEventFallbackSetting.Key, eventTransportFlags.Lookup(tapEventFallbackSetting.Flag)); err != nil {
		panic(err)
	}
	if err := viper.BindEnv(tapEventFallbackSetting.Key, tapEventFallbackSetting.Environment); err != nil {
		panic(err)
	}
	_ = viper.BindPFlag("tap.events.destination_id", TapCmd.PersistentFlags().Lookup("event-destination-id"))
	_ = viper.BindPFlag("tap.events.destination_access", TapCmd.PersistentFlags().Lookup("event-destination-access"))
	_ = viper.BindPFlag("tap.events.trusted_cert", TapCmd.PersistentFlags().Lookup("event-trusted-cert"))
	_ = viper.BindPFlag("tap.events.ingress.destination_id", TapCmd.PersistentFlags().Lookup("event-ingress-destination-id"))
	if err := viper.BindPFlag(tapEventSpoolBytesSetting.Key, eventTransportFlags.Lookup(tapEventSpoolBytesSetting.Flag)); err != nil {
		panic(err)
	}
	if err := viper.BindEnv(tapEventSpoolBytesSetting.Key, tapEventSpoolBytesSetting.Environment); err != nil {
		panic(err)
	}
	if err := hunterconfig.TapEventSpoolAge.Bind(viper.GetViper(), eventTransportFlags); err != nil {
		panic(err)
	}
	for _, setting := range []cmdutil.Uint64Setting{tapEventIngressWALBytes, tapEventIngressBatchBytes} {
		flag := eventTransportFlags.Lookup(setting.Flag)
		cmdutil.WrapUnsignedCountFlag(flag, setting)
		if err := viper.BindPFlag(setting.Key, flag); err != nil {
			panic(err)
		}
		if err := viper.BindEnv(setting.Key, setting.Environment); err != nil {
			panic(err)
		}
	}

	// PCAP configuration
	_ = viper.BindPFlag("tap.write_file", TapCmd.PersistentFlags().Lookup("write-file"))
	_ = viper.BindPFlag("tap.auto_rotate_pcap.enabled", TapCmd.PersistentFlags().Lookup("auto-rotate-pcap"))
	_ = viper.BindPFlag("tap.auto_rotate_pcap.output_dir", TapCmd.PersistentFlags().Lookup("auto-rotate-pcap-dir"))
	_ = viper.BindPFlag("tap.auto_rotate_pcap.file_pattern", TapCmd.PersistentFlags().Lookup("auto-rotate-pcap-pattern"))
	_ = viper.BindPFlag("tap.auto_rotate_pcap.idle_timeout", TapCmd.PersistentFlags().Lookup("auto-rotate-idle-timeout"))
	_ = viper.BindPFlag("tap.auto_rotate_pcap.max_size", TapCmd.PersistentFlags().Lookup("auto-rotate-max-size"))

	// Virtual interface
	_ = viper.BindPFlag("tap.virtual_interface", TapCmd.PersistentFlags().Lookup("virtual-interface"))
	_ = viper.BindPFlag("tap.vif_name", TapCmd.PersistentFlags().Lookup("vif-name"))
	_ = viper.BindPFlag("tap.vif_type", TapCmd.PersistentFlags().Lookup("vif-type"))
	_ = viper.BindPFlag("tap.vif_buffer_size", TapCmd.PersistentFlags().Lookup("vif-buffer-size"))
	_ = viper.BindPFlag("tap.vif_netns", TapCmd.PersistentFlags().Lookup("vif-netns"))
	_ = viper.BindPFlag("tap.vif_drop_privileges", TapCmd.PersistentFlags().Lookup("vif-drop-privileges"))

	// Command hooks
	_ = viper.BindPFlag("tap.pcap_command", TapCmd.PersistentFlags().Lookup("pcap-command"))
	_ = viper.BindPFlag("tap.voip_command", TapCmd.PersistentFlags().Lookup("voip-command"))
	_ = viper.BindPFlag("tap.command_timeout", TapCmd.PersistentFlags().Lookup("command-timeout"))
	_ = viper.BindPFlag("tap.command_concurrency", TapCmd.PersistentFlags().Lookup("command-concurrency"))

	// Detection
	_ = viper.BindPFlag("tap.enable_detection", TapCmd.PersistentFlags().Lookup("detect"))

	// Statistics
	_ = viper.BindPFlag("tap.display_stats", TapCmd.PersistentFlags().Lookup("stats"))

	// TLS
	_ = viper.BindPFlag("tap.tls.cert_file", TapCmd.PersistentFlags().Lookup("tls-cert"))
	_ = viper.BindPFlag("tap.tls.key_file", TapCmd.PersistentFlags().Lookup("tls-key"))
	_ = viper.BindPFlag("tap.tls.ca_file", TapCmd.PersistentFlags().Lookup("tls-ca"))
	_ = viper.BindPFlag("tap.tls.client_auth", TapCmd.PersistentFlags().Lookup("tls-client-auth"))
	_ = viper.BindPFlag("tap.insecure", TapCmd.PersistentFlags().Lookup("insecure"))
	// TLS keylog viper bindings
	_ = viper.BindPFlag("tap.tls_keylog.output_dir", TapCmd.PersistentFlags().Lookup("tls-keylog-dir"))
	_ = viper.BindPFlag("security.api_keys.enabled", TapCmd.PersistentFlags().Lookup("api-key-auth"))

	// Filter policy
	_ = viper.BindPFlag("tap.no_filter_policy", TapCmd.PersistentFlags().Lookup("no-filter-policy"))
	_ = viper.BindPFlag(tapDebugListenSetting.Key, TapCmd.PersistentFlags().Lookup(tapDebugListenSetting.Flag))
	_ = viper.BindPFlag(tapDebugAccessSetting.Key, TapCmd.PersistentFlags().Lookup(tapDebugAccessSetting.Flag))

	// ============================================================
	// GPU Acceleration (CUDA build only)
	// ============================================================
	RegisterGPUFlags(TapCmd)
	BindGPUViperFlags(TapCmd)

	// ============================================================
	// LI (Lawful Interception) - requires -tags li build
	// ============================================================
	RegisterLIFlags(TapCmd)
	BindLIViperFlags(TapCmd)
}

func structuredLoggingConfig() (int, *processor.StructuredLogConfig) {
	dir := cmdutil.GetStringConfig("logs.dir", structuredLogFlags.Directory)
	return cmdutil.GetIntConfig("events.queue_size", structuredLogFlags.EventQueueSize), &processor.StructuredLogConfig{
		Enabled: dir != "" || viper.GetBool("logs.enabled"), Directory: dir,
		Format: cmdutil.GetStringConfig("logs.format", structuredLogFlags.Format), Streams: viper.GetStringSlice("logs.streams"),
		RotateInterval: viper.GetDuration("logs.rotate_interval"), QueueSize: cmdutil.GetIntConfig("logs.queue_size", structuredLogFlags.QueueSize),
		EmitStage: cmdutil.GetStringConfig("logs.emit_stage", structuredLogFlags.EmitStage), PostRotateCommand: cmdutil.GetStringConfig("logs.post_rotate_command", structuredLogFlags.PostRotateCommand),
		EventDropPolicy:         cmdutil.GetStringConfig("events.drop_policy", structuredLogFlags.EventDropPolicy),
		IncludeHTTPHeaders:      cmdutil.GetBoolConfig("logs.include_http_headers", structuredLogFlags.IncludeHTTPHeaders),
		IncludeEmailBodyPreview: cmdutil.GetBoolConfig("logs.include_email_body_preview", structuredLogFlags.IncludeEmailBodyPreview),
		ExtractFiles:            cmdutil.GetBoolConfig("files.extract", structuredLogFlags.ExtractFiles), ExtractionDirectory: cmdutil.GetStringConfig("files.extract_dir", structuredLogFlags.ExtractionDirectory),
		FileMaxSize: viper.GetInt64("files.max_size"), FileTotalSize: viper.GetInt64("files.total_size"),
	}
}

func runTap(cmd *cobra.Command, args []string) error {
	return runTapProtocol(cmd, args, protocolcatalog.MustLookup("generic"), cmdutil.GetStringConfig("tap.bpf_filter", bpfFilter), tapRuntimeHooks{})
}

func runTapProtocol(cmd *cobra.Command, args []string, protocol protocolcatalog.Spec, effectiveBPF string, hooks tapRuntimeHooks) error {
	hooks.MediaRuleConfig = tapPreparedMediaRuleConfig(cmd)
	hooks.EventTransport = tapPreparedEventTransport(cmd)
	hooks.PacketDedup = tapPreparedPacketDedup(cmd)
	logger.Info("Starting lippycat in standalone tap mode", "protocol", protocol.Name)

	security, securityErr := cmdutil.ResolveSecurityTransport(viper.GetViper(), filterStoreFlags, "tap", true)
	if securityErr != nil {
		return securityErr
	}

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

	// Build TLS keylog config if output directory is specified
	var tlsKeylogConfig *processor.TLSKeylogWriterConfig
	keylogDir := cmdutil.GetStringConfig("tap.tls_keylog.output_dir", tlsKeylogDir)
	if keylogDir != "" {
		tlsKeylogConfig = &processor.TLSKeylogWriterConfig{
			OutputDir:   keylogDir,
			FilePattern: "session_{timestamp}.keys",
			MaxEntries:  10000,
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

		logger.Info("API key authentication configured", "num_keys", len(apiKeys))
	}

	// Set default tap ID to hostname if not specified
	effectiveTapID, err := tapMediaRuleProcessorID(cmd)
	if err != nil {
		return err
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
		DisplayStats:              cmdutil.GetBoolConfig("tap.display_stats", displayStats),
		PcapWriterConfig:          nil, // Per-call PCAP is VoIP-specific, use tap voip
		AutoRotateConfig:          autoRotateConfig,
		CommandExecutorConfig:     commandExecutorConfig,
		EnableDetection:           cmdutil.GetBoolConfig("tap.enable_detection", enableDetection),
		// TLS configuration (TLS enabled by default unless --insecure is set)
		TLSEnabled:    !security.Insecure,
		TLSCertFile:   cmdutil.GetStringConfig("tap.tls.cert_file", tlsCertFile),
		TLSKeyFile:    cmdutil.GetStringConfig("tap.tls.key_file", tlsKeyFile),
		TLSCAFile:     cmdutil.GetStringConfig("tap.tls.ca_file", tlsCAFile),
		TLSClientAuth: security.ClientAuth,
		// API Key Authentication
		AuthConfig: authConfig,
		// Virtual interface configuration
		VirtualInterface:      cmdutil.GetBoolConfig("tap.virtual_interface", virtualInterface),
		VirtualInterfaceName:  cmdutil.GetStringConfig("tap.vif_name", virtualInterfaceName),
		VirtualInterfaceType:  cmdutil.GetStringConfig("tap.vif_type", vifType),
		VifBufferSize:         cmdutil.GetIntConfig("tap.vif_buffer_size", vifBufferSize),
		VifNetNS:              cmdutil.GetStringConfig("tap.vif_netns", vifNetNS),
		VifDropPrivilegesUser: cmdutil.GetStringConfig("tap.vif_drop_privileges", vifDropPrivileges),
		// TLS keylog configuration (for decryption support)
		TLSKeylogConfig: tlsKeylogConfig,
	}

	if err := applyTapUpstreamConfig(cmd, &config); err != nil {
		return err
	}

	// Apply LI configuration (only available in -tags li builds)
	if liConfig := GetLIConfig(); liConfig != nil {
		config.LIEnabled = liConfig.Enabled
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
			"To explicitly allow insecure connections (NOT RECOMMENDED), use: --insecure\n\n" +
			"WARNING: Insecure mode accepts unencrypted TUI connections!")
	}

	// Display security banner
	if !config.TLSEnabled {
		logger.Warn("═══════════════════════════════════════════════════════════")
		logger.Warn("  SECURITY WARNING: TLS ENCRYPTION DISABLED")
		logger.Warn("  Management interface will accept UNENCRYPTED connections")
		logger.Warn("  This mode should ONLY be used in trusted networks")
		logger.Warn("═══════════════════════════════════════════════════════════")
	} else {
		authMode := "Server TLS"
		if config.TLSClientAuth {
			authMode = "Mutual TLS (client certs required)"
		}
		logger.Info("═══════════════════════════════════════════════════════════")
		logger.Info("  Security: TLS ENABLED")
		logger.Info("  Authentication mode: " + authMode)
		logger.Info("═══════════════════════════════════════════════════════════")
	}

	// Validate configuration
	if config.ListenAddr == "" {
		return fmt.Errorf("listen address is required")
	}

	// The shared runtime builds the processor/source/filter graph and applies
	// own-traffic exclusions consistently with protocol-specific tap commands.
	runtime, err := newTapRuntime(config, effectiveBPF, protocol, hooks)
	if err != nil {
		return err
	}

	logger.Info("Tap configuration",
		"tap_id", effectiveTapID,
		"mode", runtime.mode,
		"interfaces", runtime.sourceConfig.Interfaces,
		"bpf_filter", runtime.sourceConfig.BPFFilter,
		"listen", config.ListenAddr,
		"upstream_candidates", config.UpstreamProcessors,
		"enable_detection", config.EnableDetection)

	return runtime.run("Tap node", config)
}

// createApplicationFilter creates an ApplicationFilter with the no-filter policy applied.
// This is a shared helper for all tap subcommands to avoid duplication.
// The gpuConfig parameter controls GPU acceleration for VoIP filtering.
func createApplicationFilter(gpuConfig GPUConfig) (*hunter.ApplicationFilter, error) {
	return createApplicationFilterWithObservationClock(gpuConfig, nil)
}

func createApplicationFilterWithObservationClock(gpuConfig GPUConfig, clock *observationclock.Clock) (*hunter.ApplicationFilter, error) {
	effectiveNoFilterPolicy := cmdutil.GetStringConfig("tap.no_filter_policy", noFilterPolicy)
	if effectiveNoFilterPolicy != "allow" && effectiveNoFilterPolicy != "deny" {
		return nil, fmt.Errorf("tap.no_filter_policy must be allow or deny")
	}
	// Convert tap GPUConfig to gpuaccel.GPUConfig.
	var acceleratorConfig *gpuaccel.GPUConfig
	if gpuConfig.EnableVoIPFilter {
		acceleratorConfig = &gpuaccel.GPUConfig{
			Enabled:      true,
			Backend:      gpuConfig.GPUBackend,
			MaxBatchSize: gpuConfig.GPUBatchSize,
		}
	}

	var appFilter *hunter.ApplicationFilter
	var err error
	if clock == nil {
		appFilter, err = hunter.NewApplicationFilter(acceleratorConfig)
	} else {
		limits, limitErr := detector.ResolveLimits(viper.GetViper())
		if limitErr != nil {
			return nil, limitErr
		}
		appFilter, err = hunter.NewApplicationFilterWithObservationClock(acceleratorConfig, limits, clock)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create application filter: %w", err)
	}

	appFilter.SetNoFilterPolicy(hunter.NoFilterPolicy(effectiveNoFilterPolicy))

	return appFilter, nil
}
