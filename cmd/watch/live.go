//go:build tui || all

package watch

import (
	"context"
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"os"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/tui"
	"github.com/muesli/termenv"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var liveCmd = &cobra.Command{
	Use:   "live",
	Short: "Live capture from network interface",
	Long: `Start live packet capture with an interactive TUI.

This is the default mode when running 'lc watch' without a subcommand.

Examples:
  lc watch live                   # Capture on default interface
  lc watch live -i eth0           # Capture on eth0
  lc watch live -i eth0 -f "port 5060"  # With BPF filter`,
	PreRunE: func(_ *cobra.Command, _ []string) error {
		if err := capture.ValidatePacketBufferConfig(); err != nil {
			return err
		}
		if err := capture.ValidateIPv4DefragConfig(); err != nil {
			return err
		}
		_, err := detector.InitDefaultChecked()
		return err
	},
	Run: runLive,
}

var (
	liveInterfaces   string
	liveFilter       string
	livePromiscuous  bool
	liveEnableGPU    bool
	liveGPUBackend   string
	liveGPUBatchSize int
	liveDebugLog     string
)

func runLive(cmd *cobra.Command, args []string) {
	// Handle debug logging - if specified, write logs to file instead of disabling
	if liveDebugLog != "" {
		f, err := os.OpenFile(liveDebugLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error opening debug log file: %v\n", err)
			os.Exit(1)
		}
		defer f.Close()
		logger.UseFile(f)
	} else if logger.InitConsole() {
		// LOG_LEVEL=DEBUG - capture to in-memory console buffer for TUI display
		logger.EnableConsoleCapture()
	} else {
		// Normal mode - disable logging to prevent corrupting TUI display
		logger.Disable()
		defer logger.Enable()
	}

	// Load buffer size from config, use flag value as fallback
	configBufferSize := viper.GetInt("watch.buffer_size")
	if configBufferSize > 0 {
		bufferSize = configBufferSize
	}

	// Load max calls from config, use flag value as fallback
	configMaxCalls := viper.GetInt("watch.max_calls")
	if configMaxCalls > 0 {
		maxCalls = configMaxCalls
	}

	// Create TUI model for live capture mode
	// Live mode: no pcapFiles, not remote, no nodesFile
	// Pass the checked transport policy for later remote switching in the TUI.
	model := tui.NewModel(
		bufferSize,
		maxCalls,
		liveInterfaces,
		liveFilter,
		nil, // pcapFiles - nil for live mode
		livePromiscuous,
		false,                               // startInRemoteMode
		"",                                  // nodesFilePath
		!viper.GetBool("watch.tls.enabled"), // insecure - passed for remote mode switching
	)
	failed := false
	defer func() {
		if err := model.CloseOffline(); err != nil {
			fmt.Fprintf(os.Stderr, "Error cleaning up offline dataset: %v\n", err)
			failed = true
		}
		model.Shutdown()
		if failed {
			os.Exit(1)
		}
	}()

	aggregator := model.PrepareLocalCallAggregator()

	// Full terminal reset (RIS) to clear any corrupted state including color palette
	fmt.Print("\033c")

	// Force color profile since termenv may have detected wrong profile during init
	lipgloss.SetColorProfile(termenv.TrueColor)

	// Start bubbletea program with mouse support
	p := tea.NewProgram(model, tea.WithAltScreen(), tea.WithMouseAllMotion())
	aggregator.SetProgram(p)
	aggregator.Start()
	defer aggregator.Stop()

	// Store program reference for packet bridge
	tui.SetCurrentProgram(p)

	analysisOptions := localEventAnalysisOptions(liveFilter)

	// Start packet capture in background
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	tui.SetCaptureHandle(cancel, done)

	go func() {
		defer close(done)
		// Wait for TUI to be fully initialized before starting capture.
		// This prevents "kevent: bad file descriptor" errors that occur when
		// capture runs before Bubbletea has completed terminal setup.
		tui.WaitForTUIReady()

		capture.StartLiveSniffer(liveInterfaces, liveFilter, func(devices []pcaptypes.PcapInterface, filter string) {
			startLiveSniffer(ctx, devices, filter, p, model.CallTracker(), aggregator, analysisOptions)
		})
	}()

	// Run TUI
	if _, err := p.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "Error running TUI: %v\n", err)
		failed = true
	}
}

func startLiveSniffer(ctx context.Context, devices []pcaptypes.PcapInterface, filter string, program *tea.Program, tracker *tui.CallTracker, aggregator *tui.LocalCallAggregator, frozenOptions ...tui.LocalEventAnalysisOptions) {
	options := tui.LocalEventAnalysisOptions{NodeID: "watch-local"}
	if len(frozenOptions) > 0 {
		options = frozenOptions[0]
	}
	if strings.TrimSpace(filter) != "" {
		options.CaptureScope = events.CaptureScopeFiltered
		options.Partial = true
	}
	pauseSignal := tui.GetGlobalPauseSignal()
	processor := func(ch <-chan capture.PacketInfo, assembler *capture.TCPAssembler) {
		tui.StartEnvelopeBridge(tui.NormalizeCaptureStream(ctx, ch, pipeline.SourceLiveCapture), program, pauseSignal, tracker, false, aggregator,
			options)
	}
	// Pass pause function to drop packets at source when paused (reduces CPU)
	err := capture.InitWithContextAndTelemetryChecked(ctx, devices, filter, processor, nil, pauseSignal.IsPaused, func(stats capture.Telemetry) {
		if program != nil {
			program.Send(tui.CaptureTelemetryMsg(stats))
		}
	}, capture.CaptureOptions{ReassembleIPFragmentsWhen: tui.IsVoIPModeEnabled})
	if err != nil {
		logger.Error("Packet capture failed", "error", err)
		if program != nil {
			program.Send(tui.CaptureCompleteMsg{Err: err})
		}
	}
}

func localEventAnalysisOptions(filter string) tui.LocalEventAnalysisOptions {
	options := tui.LocalEventAnalysisOptions{NodeID: "watch-local", Policy: eventconfig.FromViper(viper.GetViper())}
	if strings.TrimSpace(filter) != "" {
		options.CaptureScope = events.CaptureScopeFiltered
		options.Partial = true
	}
	return options
}

func init() {
	liveCmd.Flags().StringVarP(&liveInterfaces, "interface", "i", "any", "interface(s) to monitor, comma separated")
	liveCmd.Flags().StringVarP(&liveFilter, "filter", "f", "", "BPF filter to apply")
	liveCmd.Flags().BoolVarP(&livePromiscuous, "promiscuous", "p", false, "use promiscuous mode")
	liveCmd.Flags().BoolVar(&liveEnableGPU, "enable-gpu", false, "enable GPU-accelerated VoIP parsing")
	liveCmd.Flags().StringVarP(&liveGPUBackend, "gpu-backend", "g", "auto", "GPU backend: 'auto', 'cuda', 'opencl', 'cpu-simd'")
	liveCmd.Flags().IntVar(&liveGPUBatchSize, "gpu-batch-size", 100, "batch size for GPU processing")
	liveCmd.Flags().StringVar(&liveDebugLog, "debug-log", "", "write debug logs to file (helps diagnose capture issues)")

	_ = viper.BindPFlag("promiscuous", liveCmd.Flags().Lookup("promiscuous"))
	_ = viper.BindPFlag("watch.gpu.enabled", liveCmd.Flags().Lookup("enable-gpu"))
	_ = viper.BindPFlag("watch.gpu.backend", liveCmd.Flags().Lookup("gpu-backend"))
	_ = viper.BindPFlag("watch.gpu.batch_size", liveCmd.Flags().Lookup("gpu-batch-size"))
}
