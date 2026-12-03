//go:build hunter || all

package hunt

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/admissionintegration"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/endorses/lippycat/internal/pkg/sipretentionconfig"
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

	cmdutil.RegisterBoolFlag(voipHuntCmd.Flags(), new(bool), hunterconfig.PreserveFragmentOriginalsSetting, "", "Forward original IP fragments alongside reassembled datagrams during live or file packet capture")
	cmdutil.RegisterBoolFlag(voipHuntCmd.Flags(), new(bool), hunterconfig.PreserveTCPOriginalsSetting, "", "Forward whole original TCP segments for selected SIP messages in live capture or file replay")
	cmdutil.RegisterBoolFlag(voipHuntCmd.Flags(), new(bool), hunterconfig.PreserveFragmentedTCPOriginalsSetting, "", "Forward complete TCP segments backed by original IP fragments during capture or file replay")

	// BPF Filter Optimization Flags (VoIP-specific)
	voipHuntCmd.Flags().BoolVarP(&hunterUDPOnly, "udp-only", "U", false, "Capture UDP SIP and media only")
	voipHuntCmd.Flags().StringVarP(&hunterSIPPorts, "sip-port", "S", "", "Restrict SIP capture to specific port(s), comma-separated (e.g., '5060' or '5060,5061,5080')")
	voipHuntCmd.Flags().StringVarP(&hunterRTPPortRanges, "rtp-port-range", "R", "", "Custom RTP port range(s), comma-separated (e.g., '8000-9000' or '8000-9000,40000-50000'). Default with local media: 10000-32768; processor media has no implicit range")

	// Pattern Matching Algorithm Flags (VoIP-specific)
	voipHuntCmd.Flags().StringVar(&hunterPatternAlgorithm, hunterconfig.PatternAlgorithmSetting.Flag, hunterconfig.PatternAlgorithmSetting.Default, "Pattern matching algorithm: 'auto', 'linear', 'aho-corasick' (default: auto)")
	voipHuntCmd.Flags().IntVar(&hunterPatternBufferMB, hunterconfig.PatternBufferSetting.Flag, hunterconfig.PatternBufferSetting.Default, "Unsupported pattern-memory budget (explicit requests are rejected)")

	// TCP SIP configuration
	voipHuntCmd.Flags().DurationVar(&hunterTCPSIPIdleTimeout, "tcp-sip-idle-timeout", 0, "Idle timeout for SIP TCP connections (default: 120s, 0 = use default)")
	registerHunterMaxStreams(voipHuntCmd)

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
	if err := viper.BindPFlag(hunterMaxStreams.Key, voipHuntCmd.Flags().Lookup(hunterMaxStreams.Flag)); err != nil {
		panic(fmt.Errorf("bind SIP TCP stream limit: %w", err))
	}
}

func runVoIPHunt(cmd *cobra.Command, args []string) (runErr error) {
	defer clearHunterMediaAdmission(cmd)
	defer clearHunterSMS(cmd)
	common, err := resolveHunterCommonConfig(viper.GetViper(), hunterCommandFlags(cmd))
	if err != nil {
		return err
	}
	candidate, err := resolveHunterVoIPConfig(viper.GetViper(), hunterVoIPFlags)
	if err != nil {
		return err
	}
	policies := candidate.Policies
	if _, err := hunterconfig.ResolvePatternConfig(viper.GetViper(), hunterVoIPFlags); err != nil {
		return err
	}
	admissionConfig, err := hunterMediaAdmissionConfig(cmd)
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
	streamConfig.SMS, err = hunterSMSConfig(cmd)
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
	streamConfig.SMS.EventMultipartSelection = config.ForwardMode == "events" && policies.Signalling != voip.SignallingNone && len(streamConfig.SMS.Keywords) != 0
	config.BindVoIPEventNativeSelection(streamConfig)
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

	hooks := hunterRuntimeHooks{capturePass: hunterVoIPProtocolPassFactory(config, streamConfig, policies)}
	if admissionConfig.Enabled {
		hooks = hunterVoIPAdmissionRuntimeHooks(config, streamConfig, policies, func(ctx context.Context) (*admissionintegration.Session, error) {
			return admissionintegration.NewSession(ctx, admissionConfig, admissionOptions)
		})
	}
	return runCatalogHunterRuntime(config, "voip", hooks)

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
	limit, err := resolveHunterMaxStreams(viper.GetViper(), cmd.Flags())
	if err != nil {
		return config, err
	}
	config.MaxStreams = limit
	config.CallExpirationTime, _, err = hunterconfig.ResolveCallExpiration(viper.GetViper(), config.CallExpirationTime)
	return config, err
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

// hunterVoIPAdmissionRuntimeHooks keeps the admission session above native pass
// replacements but inside the same owner as constructor/setup and final cleanup.
func hunterVoIPAdmissionRuntimeHooks(config hunter.Config, stream voip.Config, policies voip.CapturePolicies, create func(context.Context) (*admissionintegration.Session, error)) hunterRuntimeHooks {
	var session *admissionintegration.Session
	return hunterRuntimeHooks{
		beforeNew: func(setup, lifetime context.Context, prepared *hunter.Config) (func() error, error) {
			ownerCtx, cancel := context.WithCancel(lifetime)
			unlink := context.AfterFunc(setup, cancel)
			var err error
			session, err = create(ownerCtx)
			unlink()
			cleanup := func() error {
				cancel()
				if session != nil {
					return session.Close()
				}
				return nil
			}
			if err != nil {
				return cleanup, fmt.Errorf("initialize hunter RTP admission: %w", err)
			}
			if session == nil {
				return cleanup, errors.New("initialize hunter RTP admission: session is unavailable")
			}
			if err := setup.Err(); err != nil {
				return cleanup, err
			}
			prepared.MediaAdmission = session
			return cleanup, nil
		},
		capturePass: func(ctx context.Context, h *hunter.Hunter) (hunter.CaptureProtocolPass, error) {
			// The session is assigned once by BeforeNew. Every later pass uses that
			// same run owner rather than the original by-value config's nil session.
			prepared := config
			prepared.MediaAdmission = session
			return hunterVoIPProtocolPassFactory(prepared, stream, policies)(ctx, h)
		},
	}
}
