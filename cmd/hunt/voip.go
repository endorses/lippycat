//go:build hunter || all

package hunt

import (
	"context"
	"errors"
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sipretentionconfig"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/smsconfig"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	// BPF filter optimization flags for VoIP hunter
	hunterUDPOnly       bool
	hunterSIPPorts      string
	hunterRTPPortRanges string

	// Pattern matching flags for VoIP hunter
	hunterPatternAlgorithm string
	hunterPatternBufferMB  int

	// TCP SIP configuration
	hunterTCPSIPIdleTimeout time.Duration
	hunterTCPMaxStreams     int
)

var voipHuntCmd = &cobra.Command{
	Use:   "voip",
	Short: "Run as VoIP hunter with call buffering",
	Long: `Run lippycat in VoIP hunter mode with packet buffering and call filtering.

VoIP hunter mode captures SIP/RTP packets, buffers them until the call can be
identified, then applies filters received from the processor. By default, only
matched calls are forwarded, reducing bandwidth and storage.

Signalling export and media capture can be controlled independently. Use
--signalling-policy=all to export eligible SIP for central selection, or none to
suppress SIP export. Use --media-policy=processor to capture media only while a
current processor rule permits it; local SIP or IP matches cannot bypass rules.

Features:
- SIP header extraction (From, To, P-Asserted-Identity)
- SDP parsing for RTP port discovery
- Per-call packet buffering (SIP + RTP)
- Filter matching using processor-provided filters
- Selective forwarding (only matched calls)

Filters are managed centrally by the processor and pushed to hunters via
the filter subscription mechanism. Use the processor's management API or
filter file to configure which SIP users to track.

Example:
  lc hunt voip --processor processor:55555
  lc hunt voip --processor 192.168.1.100:55555 --interface eth0`,
	RunE: runVoIPHunt,
}

func init() {
	HuntCmd.AddCommand(voipHuntCmd)
	if err := smsconfig.RegisterFlags(voipHuntCmd, viper.GetViper(), "hunter.voip.sms"); err != nil {
		panic(err)
	}
	cmdutil.RegisterMediaAdmissionFlags(voipHuntCmd, viper.GetViper(), "hunter.voip.rtp_ebpf")
	voipHuntCmd.Flags().String("signalling-policy", "matched", "SIP forwarding policy: matched, all or none")
	voipHuntCmd.Flags().String("media-policy", "local", "Media selection authority: local or processor")

	// BPF Filter Optimization Flags (VoIP-specific)
	voipHuntCmd.Flags().BoolVarP(&hunterUDPOnly, "udp-only", "U", false, "")
	voipHuntCmd.Flags().Lookup("udp-only").Deprecated = "this flag misses TCP SIP traffic; use --sip-port instead for proper BPF filtering"
	voipHuntCmd.Flags().Lookup("udp-only").Hidden = true
	voipHuntCmd.Flags().StringVarP(&hunterSIPPorts, "sip-port", "S", "", "Restrict SIP capture to specific port(s), comma-separated (e.g., '5060' or '5060,5061,5080')")
	voipHuntCmd.Flags().StringVarP(&hunterRTPPortRanges, "rtp-port-range", "R", "", "Custom RTP port range(s), comma-separated (e.g., '8000-9000' or '8000-9000,40000-50000'). Default with local media: 10000-32768; processor media has no implicit range")

	// Pattern Matching Algorithm Flags (VoIP-specific)
	voipHuntCmd.Flags().StringVar(&hunterPatternAlgorithm, "pattern-algorithm", "auto", "Pattern matching algorithm: 'auto', 'linear', 'aho-corasick' (default: auto)")
	voipHuntCmd.Flags().IntVar(&hunterPatternBufferMB, "pattern-buffer-mb", 64, "Unsupported pattern-memory budget (explicit requests are rejected)")

	// TCP SIP configuration
	voipHuntCmd.Flags().DurationVar(&hunterTCPSIPIdleTimeout, "tcp-sip-idle-timeout", 0, "Idle timeout for SIP TCP connections (default: 120s, 0 = use default)")
	voipHuntCmd.Flags().IntVar(&hunterTCPMaxStreams, "tcp-max-streams", 0, "Maximum active buffered TCP SIP connections, both directions per slot (0 = unlimited)")

	hunterVoIPFlags = voipHuntCmd.Flags()
	if err := bindHunterVoIPConfig(viper.GetViper(), hunterVoIPFlags); err != nil {
		panic(err)
	}

	// Bind pattern algorithm flags to viper
	if err := bindHunterPatternConfig(viper.GetViper(), voipHuntCmd.Flags()); err != nil {
		panic(err)
	}
	if err := bindHunterSIPIdleTimeout(viper.GetViper(), voipHuntCmd.Flags()); err != nil {
		panic(err)
	}
	_ = viper.BindPFlag("voip.max_streams", voipHuntCmd.Flags().Lookup("tcp-max-streams"))
}

func runVoIPHunt(cmd *cobra.Command, args []string) (runErr error) {
	common, err := resolveHunterCommonConfig(viper.GetViper(), hunterCommandFlags(cmd))
	if err != nil {
		return err
	}
	candidate, err := resolveHunterVoIPConfig(viper.GetViper(), hunterVoIPFlags)
	if err != nil {
		return err
	}
	policies := candidate.Policies
	if _, err := resolveHunterPatternConfig(viper.GetViper(), hunterVoIPFlags); err != nil {
		return err
	}
	admissionConfig, err := cmdutil.ReadMediaAdmissionConfig(viper.GetViper(), "hunter.voip.rtp_ebpf")
	if err != nil {
		return err
	}
	streamConfig, err := huntSIPStreamConfig(cmd)
	if err != nil {
		return err
	}
	var sipErrorMu sync.Mutex
	var sipError error
	streamConfig.OnSIPRetentionError = func(err error) {
		if err == nil {
			return
		}
		sipErrorMu.Lock()
		defer sipErrorMu.Unlock()
		if sipError == nil {
			sipError = err
			logger.Warn("SIP capture retention refused", "error", err)
		}
	}
	defer func() {
		if len(common.OfflineFiles) > 0 {
			sipErrorMu.Lock()
			runErr = errors.Join(runErr, sipError)
			sipErrorMu.Unlock()
		}
	}()
	streamConfig.SMS, err = smsconfig.ReadConfig(viper.GetViper(), "hunter.voip.sms")
	if err != nil {
		return err
	}
	logger.Info("Starting lippycat in VoIP hunter mode")
	logger.Info("VoIP filters will be received from processor via filter subscription")

	_, securityErr := cmdutil.ResolveSecurityTransport(viper.GetViper(), eventPolicyFlags, "hunter", false)
	if securityErr != nil {
		return securityErr
	}

	// Build optimized BPF filter using VoIPFilterBuilder
	baseBPFFilter := common.BPFFilter
	effectiveBPFFilter := baseBPFFilter

	// All BPF and admission inputs come from this checked candidate.
	voipUDPOnly, voipSIPPorts, voipRTPPortRanges := candidate.UDPOnly, candidate.SIPPorts, candidate.RTPPortRanges
	if voipSIPPorts == "" && !voipUDPOnly {
		logger.Warn("No --sip-port specified: capturing all TCP traffic for SIP detection")
		logger.Warn("For better performance, use: --sip-port 5060 (or your SIP port)")
	}
	if !admissionConfig.Enabled {
		effectiveBPFFilter = candidate.captureFilter(baseBPFFilter)
		if voipUDPOnly || voipSIPPorts != "" || voipRTPPortRanges != "" {
			logger.Info("VoIP BPF filter optimization enabled", "udp_only", voipUDPOnly, "sip_ports", voipSIPPorts, "rtp_port_ranges", voipRTPPortRanges, "effective_filter", effectiveBPFFilter)
		}
	}

	var admissionOptions admissionintegration.SessionOptions
	if admissionConfig.Enabled {
		policy, err := candidate.admissionFilter(baseBPFFilter)
		if err != nil {
			return err
		}
		effectiveBPFFilter = policy.Expression
		admissionOptions = admissionintegration.SessionOptions{SIPPorts: policy.SIPPorts, UDPOnly: policy.UDPOnly, ESPEnabled: true}
		for _, r := range policy.RTPPortRanges {
			admissionOptions.RTPPortRanges = append(admissionOptions.RTPPortRanges, admissionintegration.PortRange{Start: r.Start, End: r.End})
		}
	}
	// Get configuration (reuse flags from parent command)
	spec := protocolHunterConfigSpec("voip", effectiveBPFFilter)
	spec.voIPConfig = &candidate
	config, err := buildHunterConfigChecked(spec, common)
	if err != nil {
		return err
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

	logger.Info("VoIP Hunter configuration",
		"hunter_id", config.HunterID,
		"processor", config.ProcessorAddr,
		"interfaces", config.Interfaces,
		"pattern_algorithm", config.PatternAlgorithm)

	if admissionConfig.Enabled {
		session, err := admissionintegration.NewSession(context.Background(), admissionConfig, admissionOptions)
		if err != nil {
			return fmt.Errorf("initialize hunter RTP admission: %w", err)
		}
		defer func() {
			if err := session.Close(); err != nil {
				logger.Error("Close hunter RTP admission", "error", err)
			}
		}()
		config.MediaAdmission = session
	}
	streamConfig.ObservationClock = observationclock.NewLive(nil)
	if len(config.OfflineFiles) > 0 {
		streamConfig.ObservationClock = observationclock.NewReplay()
	}
	var bufferMgr *voip.BufferManager
	return runCatalogHunterRuntime(config, "voip", hunterRuntimeHooks{
		setup: func(_ context.Context, _ *hunter.Hunter) (func(), error) {
			if config.MediaAdmission != nil {
				return nil, nil
			}
			bufferMgr = voip.NewBufferManagerWithObservationClock(5*time.Second, 200, streamConfig.ObservationClock)
			logger.Info("VoIP buffer manager initialized", "max_age", "5s", "max_size", 200)
			return bufferMgr.Close, nil
		},
		start: func(ctx context.Context, h *hunter.Hunter) error {
			if config.MediaAdmission != nil {
				return runAdmissionVoIPHunter(ctx, h, config.MediaAdmission, config.Interfaces, streamConfig, policies)
			}
			if len(config.VoIPInterfaceDomains) > 0 {
				return runScopedVoIPHunter(ctx, h, mediaadmission.Config{InterfaceDomains: config.VoIPInterfaceDomains}, config.Interfaces, streamConfig, nil, policies)
			}
			return runVoIPHunterWithBuffering(ctx, h, bufferMgr, streamConfig, policies)
		},
	})
}

// runVoIPHunterWithBuffering wraps hunter packet processing with VoIP buffering and TCP reassembly
func runVoIPHunterWithBuffering(ctx context.Context, h *hunter.Hunter, bufferMgr *voip.BufferManager, streamConfig voip.Config, policyOptions ...voip.CapturePolicies) error {
	tracker := voip.NewCallTrackerWithConfig(&streamConfig)
	defer tracker.Shutdown()
	owner := newHunterVoIPCaptureOwner(ctx, tracker, h, bufferMgr, streamConfig)
	defer func() {
		if err := owner.Close(); err != nil {
			logger.Error("Close hunter VoIP capture", "error", err)
		}
	}()
	processor := owner.VoIPPacketProcessor
	policies := voip.CapturePolicies{}
	if len(policyOptions) > 0 {
		policies = policyOptions[0]
	}
	if err := processor.SetCapturePolicies(policies, hunterMediaResolver(h)); err != nil {
		return err
	}
	if err := processor.SetSMSConfig(streamConfig.SMS); err != nil {
		return err
	}

	h.SetPacketProcessor(owner)

	logger.Info("VoIP hunter initialized with full TCP reassembly",
		"tcp_handler", "HunterForwardHandler",
		"tcp_assembler", "reassembly.Assembler",
		"udp_handler", "UDPPacketHandler",
		"buffer_manager", "enabled",
		"features", "TCP SIP reassembly, UDP SIP buffering, UDP RTP buffering")

	owner.start()

	// Start the hunter's normal operation
	// The hunter will capture packets and forward them via its existing pipeline:
	// - TCP SIP packets: reassembled by tcpassembly, filtered by HunterForwardHandler
	// - UDP SIP packets: buffered by UDPPacketHandler until filter decision
	// - UDP RTP packets: buffered by UDPPacketHandler, associated with SIP calls
	if err := h.Start(ctx); err != nil {
		return fmt.Errorf("failed to start hunter: %w", err)
	}

	return nil
}

func huntSIPStreamConfig(cmd *cobra.Command) (voip.Config, error) {
	config := *voip.GetConfig()
	limits, err := sipretentionconfig.Read(viper.GetViper())
	if err != nil {
		return config, err
	}
	config.SIPRetainedPayloadBytes, config.SIPRetainedMetadataBytes = limits.PayloadBytes, limits.MetadataBytes
	config.SIPRetention = sipretention.New(limits.PayloadBytes, limits.MetadataBytes)
	idle, err := resolveHunterSIPIdleTimeout(viper.GetViper(), cmd.Flags())
	if err != nil {
		return config, err
	}
	config.TCPSIPIdleTimeout = idle
	limit, err := cmdutil.GetIntConfigStrict("voip.max_streams", hunterTCPMaxStreams)
	if cmd.Flags().Changed("tcp-max-streams") {
		limit, err = hunterTCPMaxStreams, nil
	}
	if err != nil {
		return config, err
	}
	if limit < 0 {
		return config, fmt.Errorf("--tcp-max-streams (voip.max_streams) must be non-negative; positive values may reject new TCP SIP streams")
	}
	config.MaxStreams = limit
	return config, nil
}

func huntCapturePolicies() (voip.CapturePolicies, error) {
	candidate, err := resolveHunterVoIPConfig(viper.GetViper(), hunterVoIPFlags)
	return candidate.Policies, err
}

// A dynamic resolver can be installed before the first control connection.
// Hunters without a rule service remain fail closed in processor media mode.
func hunterMediaResolver(h any) voip.RemoteMediaResolver {
	if provider, ok := h.(interface {
		VoIPMediaResolver() voip.RemoteMediaResolver
	}); ok {
		return provider.VoIPMediaResolver()
	}
	return nil
}
