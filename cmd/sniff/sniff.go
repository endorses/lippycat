//go:build cli || all

package sniff

import (
	"context"
	"errors"
	"github.com/endorses/lippycat/internal/pkg/sipretentionconfig"
	"os"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/radiusconfig"
	"github.com/endorses/lippycat/internal/pkg/vinterface"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var SniffCmd = &cobra.Command{
	Use:               "sniff",
	Short:             "Start lippycat in sniff mode",
	Long:              `Start lippycat in sniff mode. Monitor the specified device`,
	PersistentPreRunE: validateLiveCaptureBufferConfig,
	RunE:              sniff,
}

func validateLiveCaptureBufferConfig(cmd *cobra.Command, args []string) error {
	if _, err := detector.ResolveLimits(viper.GetViper()); err != nil {
		return err
	}
	if err := capture.ValidateIPDefragConfig(); err != nil {
		return err
	}
	if cmd != nil && cmd.Name() == "voip" {
		if _, err := sipretentionconfig.Read(viper.GetViper()); err != nil {
			return err
		}
	}
	if cmd != nil {
		bindSniffEventFlags(cmd)
	}
	if err := capture.ValidatePacketBufferConfig(); err != nil {
		return err
	}
	if err := validateReplayOptions(cmd, args); err != nil {
		return err
	}
	return validateSniffAnalysisPolicy()
}

var (
	interfaces  string
	filter      string
	readFile    string
	writeFile   string
	promiscuous bool
	quiet       bool
	format      string

	// ESP-NULL decapsulation flags
	espNull      bool
	espHeuristic bool
	espICVSize   int

	// Virtual interface flags
	virtualInterface     bool
	virtualInterfaceName string
	vifStartupDelay      time.Duration
	vifReplayTiming      bool
	vifType              string
	vifBufferSize        int
	vifNetNS             string
	vifDropPrivileges    string
)

func sniff(cmd *cobra.Command, args []string) error {
	if err := capture.ValidateIPDefragConfig(); err != nil {
		return err
	}
	if _, err := detector.InitDefaultChecked(); err != nil {
		return err
	}
	return sniffConfigured(cmd, args, nil, filter)
}

func sniffConfigured(cmd *cobra.Command, args []string, radiusConfig *radiusconfig.Config, effectiveFilter string) error {
	return sniffConfiguredWithVirtualInterface(cmd, args, radiusConfig, effectiveFilter, startVirtualInterfaceSinkContext)
}

func sniffConfiguredWithVirtualInterface(cmd *cobra.Command, args []string, radiusConfig *radiusconfig.Config, effectiveFilter string,
	startInterface func(context.Context, vinterface.Config, bool, time.Duration) (*virtualInterfaceEnvelopeSink, error)) error {
	// Set quiet mode in viper so it's accessible globally
	viper.Set("sniff.quiet", quiet)
	viper.Set("sniff.format", format)
	viper.Set("sniff.write_file", writeFile)

	// Set virtual interface configuration values
	if cmd.Flags().Changed("virtual-interface") {
		viper.Set("sniff.virtual_interface", virtualInterface)
	}
	if cmd.Flags().Changed("vif-name") {
		viper.Set("sniff.vif_name", virtualInterfaceName)
	}
	if cmd.Flags().Changed("vif-startup-delay") {
		viper.Set("sniff.vif_startup_delay", vifStartupDelay)
	}
	if cmd.Flags().Changed("vif-replay-timing") {
		viper.Set("sniff.vif_replay_timing", vifReplayTiming)
	}
	if cmd.Flags().Changed("vif-type") {
		viper.Set("sniff.vif_type", vifType)
	}
	if cmd.Flags().Changed("vif-buffer-size") {
		viper.Set("sniff.vif_buffer_size", vifBufferSize)
	}
	if cmd.Flags().Changed("vif-netns") {
		viper.Set("sniff.vif_netns", vifNetNS)
	}
	if cmd.Flags().Changed("vif-drop-privileges") {
		viper.Set("sniff.vif_drop_privileges", vifDropPrivileges)
	}

	files := collectReadFiles(readFile, args)
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	if len(files) != 0 {
		var cleanup func()
		ctx, cleanup = offlineReplayContext(cmd)
		defer cleanup()
	}
	var runErr error
	// The local pipeline owns ordinary RADIUS association and shares that same
	// observation with optional consumers before packet fan-out.
	analysisErr := withEventAnalysisMode(files, structuredLogAnalysisProfile("sniff", filter), filter, true, func(logSession *sniffEventSession) {
		registrations := []pipeline.SinkRegistration{{Name: "cli", Sink: newCLIEnvelopeSink(os.Stdout, format, quiet)}}
		composed := false
		defer func() {
			if !composed {
				for _, registration := range registrations {
					runErr = errors.Join(runErr, registration.Sink.Close(context.Background()))
				}
			}
		}()
		var vifSink *virtualInterfaceEnvelopeSink
		if viper.GetBool("sniff.virtual_interface") {
			cfg := vinterface.DefaultConfig()
			if value := viper.GetString("sniff.vif_name"); value != "" {
				cfg.Name = value
			}
			if value := viper.GetString("sniff.vif_type"); value != "" {
				cfg.Type = value
			}
			if value := viper.GetInt("sniff.vif_buffer_size"); value > 0 {
				cfg.BufferSize = value
			}
			cfg.NetNS = viper.GetString("sniff.vif_netns")
			cfg.DropPrivilegesUser = viper.GetString("sniff.vif_drop_privileges")
			var err error
			vifSink, err = startInterface(ctx, cfg, viper.GetBool("sniff.vif_replay_timing"), viper.GetDuration("sniff.vif_startup_delay"))
			if err != nil {
				if ctx.Err() != nil {
					runErr = err
					return
				}
				if len(files) != 0 && vinterface.IsPermissionDenied(err) {
					logger.Error("Virtual interface replay requires elevated privileges", "error", err, "interface_name", cfg.Name, "solution", "Run with sudo or add CAP_NET_ADMIN capability")
					runErr = err
					return
				}
				logger.Error("Failed to start virtual interface; continuing without it", "error", err, "interface_name", cfg.Name)
			} else {
				registrations = append(registrations, pipeline.SinkRegistration{Name: "virtual-interface", Sink: vifSink})
			}
		}
		if writeFile != "" {
			pcapSink, err := newPCAPEnvelopeSink(writeFile)
			if err != nil {
				logger.Error("Failed to create PCAP sink", "file", writeFile, "error", err)
			} else {
				registrations = append(registrations, pipeline.SinkRegistration{Name: "pcap", Sink: pcapSink})
			}
		}
		fanout, err := pipeline.NewPacketFanout(registrations...)
		if err != nil {
			runErr = err
			logger.Error("Failed to compose local packet sinks", "error", err)
			return
		}
		composed = true
		localPipeline := &localEnvelopePipeline{fanout: fanout, radiusConfig: radiusConfig, logSession: logSession}
		defer func() { runErr = errors.Join(runErr, localPipeline.close()) }()

		processor := func(kind pipeline.SourceKind) func(<-chan capture.PacketInfo) {
			return func(ch <-chan capture.PacketInfo) { localPipeline.process(ch, kind) }
		}
		if len(files) == 0 {
			capture.StartLiveSniffer(interfaces, effectiveFilter, func(devices []pcaptypes.PcapInterface, filter string) {
				runErr = capture.RunWithSignalHandlerChecked(devices, filter, processor(pipeline.SourceLiveCapture))
			})
		} else {
			opts := replayOptionsForSession(sniffReplayOptions(), logSession)
			before := opts.BeforePass
			opts.BeforePass = func(pass uint64) error {
				if vifSink != nil {
					vifSink.timing.Reset()
				}
				return before(pass)
			}
			startErr := capture.StartOfflineSnifferOrdered(files, effectiveFilter, func(devices []pcaptypes.PcapInterface, filter string) {
				runErr = capture.RunOfflineOrderedRepeated(ctx, devices, filter, opts, func(passCtx context.Context, ch <-chan capture.PacketInfo) error {
					return localPipeline.processContext(passCtx, ch, pipeline.SourcePCAPReplay)
				})
			})
			runErr = errors.Join(startErr, runErr)
		}
		logger.Info("Packet processing completed", "total_packets", localPipeline.count)
	})
	runErr = errors.Join(analysisErr, runErr)
	if ctx.Err() != nil && onlyReplayCancellation(runErr) {
		return nil
	}
	return runErr
}

// collectReadFiles combines the --read-file/-r flag value with any leftover
// positional arguments into a single ordered file list. Cobra only ever
// assigns one token to a plain string flag, so `-r a.pcap b.pcap` leaves
// "b.pcap" as a positional argument rather than a second file — this
// reunites them so multi-file offline reads work as typed.
func collectReadFiles(flagValue string, positional []string) []string {
	var files []string
	if flagValue != "" {
		files = append(files, flagValue)
	}
	files = append(files, positional...)
	return files
}

func init() {
	registerStructuredLogFlags(SniffCmd)
	SniffCmd.PersistentFlags().Int("replay-loop", 1, "Number of PCAP replay passes (0 repeats until interrupted)")
	SniffCmd.PersistentFlags().Duration("replay-loop-delay", 0, "Delay between PCAP replay passes")
	_ = viper.BindPFlag("sniff.replay_loop", SniffCmd.PersistentFlags().Lookup("replay-loop"))
	_ = viper.BindPFlag("sniff.replay_loop_delay", SniffCmd.PersistentFlags().Lookup("replay-loop-delay"))
	SniffCmd.AddCommand(voipCmd)
	SniffCmd.AddCommand(dnsCmd)
	SniffCmd.AddCommand(emailCmd)
	SniffCmd.AddCommand(tlsCmd)
	SniffCmd.AddCommand(httpCmd)
	SniffCmd.PersistentFlags().StringVarP(&interfaces, "interface", "i", "any", "interface(s) to monitor, comma separated")
	SniffCmd.PersistentFlags().StringVarP(&filter, "filter", "f", "", "bpf filter to apply")
	SniffCmd.PersistentFlags().StringVarP(&readFile, "read-file", "r", "", "read from pcap file")
	SniffCmd.PersistentFlags().BoolVarP(&promiscuous, "promiscuous", "p", false, "use promiscuous mode (captures all network traffic - use with caution)")
	SniffCmd.PersistentFlags().BoolVarP(&quiet, "quiet", "q", false, "quiet mode - don't print packets (better performance)")
	SniffCmd.PersistentFlags().StringVar(&format, "format", "json", "output format: json, text")
	SniffCmd.Flags().StringVarP(&writeFile, "write-file", "w", "", "write to pcap file")

	// ESP-NULL Decapsulation Flags (inherited by voip subcommand)
	SniffCmd.PersistentFlags().BoolVar(&espNull, "esp-null", false, "Assume all ESP traffic is NULL-encrypted (skip content heuristics)")
	SniffCmd.PersistentFlags().BoolVar(&espHeuristic, "esp-heuristic", false, "Detect ESP-NULL traffic by sniffing payload content (off by default)")
	SniffCmd.PersistentFlags().IntVar(&espICVSize, "esp-icv-size", -1, "ESP ICV size in bytes (0, 8, 12, 16; -1 = auto-detect). Requires --esp-null")

	// Virtual Interface Flags (inherited by voip subcommand)
	SniffCmd.PersistentFlags().BoolVarP(&virtualInterface, "virtual-interface", "V", false, "Enable virtual network interface for packet injection")
	SniffCmd.PersistentFlags().StringVar(&virtualInterfaceName, "vif-name", "lc0", "Virtual interface name (default: lc0)")
	SniffCmd.PersistentFlags().DurationVar(&vifStartupDelay, "vif-startup-delay", 3*time.Second, "Delay before packet injection starts (allows tools to attach)")
	SniffCmd.PersistentFlags().BoolVar(&vifReplayTiming, "vif-replay-timing", false, "Respect original packet timing from PCAP (like tcpreplay)")
	SniffCmd.PersistentFlags().StringVar(&vifType, "vif-type", "tap", "Virtual interface type: tap (Layer 2) or tun (Layer 3)")
	SniffCmd.PersistentFlags().IntVar(&vifBufferSize, "vif-buffer-size", 65536, "Injection queue buffer size (packets)")
	SniffCmd.PersistentFlags().StringVar(&vifNetNS, "vif-netns", "", "Network namespace for interface isolation (requires CAP_SYS_ADMIN)")
	SniffCmd.PersistentFlags().StringVar(&vifDropPrivileges, "vif-drop-privileges", "", "Drop privileges to specified user after interface creation (requires running as root)")

	_ = viper.BindPFlag("promiscuous", SniffCmd.PersistentFlags().Lookup("promiscuous"))
	_ = viper.BindPFlag("sniff.quiet", SniffCmd.PersistentFlags().Lookup("quiet"))
	_ = viper.BindPFlag("sniff.format", SniffCmd.PersistentFlags().Lookup("format"))

	// Bind ESP-NULL flags to viper
	_ = viper.BindPFlag("esp_null", SniffCmd.PersistentFlags().Lookup("esp-null"))
	_ = viper.BindPFlag("esp_heuristic", SniffCmd.PersistentFlags().Lookup("esp-heuristic"))
	_ = viper.BindPFlag("esp_icv_size", SniffCmd.PersistentFlags().Lookup("esp-icv-size"))

	// Bind virtual interface flags to viper
	_ = viper.BindPFlag("sniff.virtual_interface", SniffCmd.PersistentFlags().Lookup("virtual-interface"))
	_ = viper.BindPFlag("sniff.vif_name", SniffCmd.PersistentFlags().Lookup("vif-name"))
	_ = viper.BindPFlag("sniff.vif_startup_delay", SniffCmd.PersistentFlags().Lookup("vif-startup-delay"))
	_ = viper.BindPFlag("sniff.vif_replay_timing", SniffCmd.PersistentFlags().Lookup("vif-replay-timing"))
	_ = viper.BindPFlag("sniff.vif_type", SniffCmd.PersistentFlags().Lookup("vif-type"))
	_ = viper.BindPFlag("sniff.vif_buffer_size", SniffCmd.PersistentFlags().Lookup("vif-buffer-size"))
	_ = viper.BindPFlag("sniff.vif_netns", SniffCmd.PersistentFlags().Lookup("vif-netns"))
	_ = viper.BindPFlag("sniff.vif_drop_privileges", SniffCmd.PersistentFlags().Lookup("vif-drop-privileges"))
}
