//go:build hunter || all

package hunt

import (
	"context"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	// HTTP-specific flags for hunter mode
	hunterHTTPPorts string

	// Content filter flags for local filtering (in addition to processor-pushed filters)
	hunterHTTPHost                                                         string // Host patterns (comma-separated)
	hunterHTTPPath                                                         string // Path patterns (comma-separated)
	hunterHTTPMethods                                                      string // HTTP methods (comma-separated)
	hunterHTTPStatusCodes                                                  string // Status codes (comma-separated)
	hunterHTTPKeywords                                                     string // Body/URL keyword patterns (comma-separated)
	hunterHTTPCaptureBody                                                  bool   // Enable body capture for keyword filtering
	hunterHTTPMaxBodySize                                                  int
	hunterHTTPBufferBytes, hunterHTTPMaxSessions, hunterHTTPMaxHeaderBytes int // Max body size to capture (bytes)

	// Reserved HTTPS content-mode flags; nonempty values are rejected.
	hunterHTTPTLSKeylog     string // Path to SSLKEYLOGFILE
	hunterHTTPTLSKeylogPipe string // Path to named pipe for key injection
)

var httpHuntCmd = &cobra.Command{
	Use:   "http",
	Short: "Run as HTTP hunter with content filtering",
	Long: `Run lippycat in HTTP hunter mode with stream-aware content filtering.

HTTP hunter mode captures HTTP traffic, applies local content filters to
completed HTTP messages reconstructed across TCP segments. Packet mode forwards
selected originals; every message sharing an original must satisfy local selection,
and remote predicates retain capture-time evidence. Event mode forwards selected
HTTP and file-metadata events. Connection and inventory observations describe
capture-eligible traffic independently of HTTP content selection.

Use --forward-mode events for normalized output. Event mode uses a 1 MiB
per-connection framing envelope and enforces --http-buffer-bytes across sessions.
It does not support --event-fallback-to-packets.

Features:
- TCP stream reconstruction and captured request/response association
- Port filtering (default: 80, 8080, 8000, 3000, 8888)
- Host/path filtering (glob patterns)
- Method and status code filtering
- Body preview keyword filtering with explicit --capture-body opt-in
- Efficient forwarding to processor

Filters can be specified locally (flags) or pushed from the processor.
Local filters apply in addition to processor-pushed filters.

HTTPS content filtering and TLS key delivery are not implemented. Nonempty
--tls-keylog and --tls-keylog-pipe settings are rejected before startup.

Example:
  lc hunt http --processor processor:55555
  lc hunt http --processor 192.168.1.100:55555 --interface eth0
  lc hunt http --processor processor:55555 --http-port 80,8080,3000
  lc hunt http --processor processor:55555 --host "*.example.com"
  lc hunt http --processor processor:55555 --path "/api/*"
  lc hunt http --processor processor:55555 --method "POST,PUT"
  lc hunt http --processor processor:55555 --keywords "password,secret" --capture-body`,
	RunE: runHTTPHunt,
}

func init() {
	HuntCmd.AddCommand(httpHuntCmd)

	// HTTP-specific flags (BPF-level filtering)
	httpHuntCmd.Flags().StringVar(&hunterHTTPPorts, hunterconfig.HTTPPortsSetting.Flag, hunterconfig.HTTPPortsSetting.Default, "HTTP port(s) to capture, comma-separated")

	// Content filter flags for local filtering
	httpHuntCmd.Flags().StringVar(&hunterHTTPHost, "host", "", "Host patterns (comma-separated, glob-style)")
	httpHuntCmd.Flags().StringVar(&hunterHTTPPath, "path", "", "Path patterns (comma-separated, glob-style)")
	httpHuntCmd.Flags().StringVar(&hunterHTTPMethods, "method", "", "HTTP methods (comma-separated)")
	httpHuntCmd.Flags().StringVar(&hunterHTTPStatusCodes, "status", "", "Status codes (comma-separated)")
	httpHuntCmd.Flags().StringVar(&hunterHTTPKeywords, "keywords", "", "Body/URL keywords (comma-separated)")
	cmdutil.RegisterBoolFlag(httpHuntCmd.Flags(), &hunterHTTPCaptureBody, hunterconfig.HTTPCaptureBodySetting, "", "Enable body capture for keyword filtering")
	cmdutil.RegisterCountFlag(httpHuntCmd.Flags(), &hunterHTTPMaxBodySize, hunterconfig.HTTPMaxBodySizeSetting, "", "Max body size to capture in bytes (default: 64KB)")

	for _, item := range []struct {
		setting cmdutil.CountSetting
		target  *int
		usage   string
	}{
		{hunterconfig.HTTPBufferBytesSetting, &hunterHTTPBufferBytes, "Aggregate logical HTTP retention: originals/proofs in packet mode, framing/provenance in event mode"},
		{hunterconfig.HTTPMaxSessionsSetting, &hunterHTTPMaxSessions, "Maximum HTTP sessions (and packet-mode directional parser workers)"},
		{hunterconfig.HTTPMaxHeaderBytesSetting, &hunterHTTPMaxHeaderBytes, "Maximum HTTP start/header/trailer bytes per message"},
	} {
		cmdutil.RegisterCountFlag(httpHuntCmd.Flags(), item.target, item.setting, "", item.usage)
		_ = viper.BindPFlag(item.setting.Key, httpHuntCmd.Flags().Lookup(item.setting.Flag))
	}

	// Reserved HTTPS content-mode flags; nonempty values are rejected.
	httpHuntCmd.Flags().StringVar(&hunterHTTPTLSKeylog, "tls-keylog", "", "Unsupported HTTPS content mode: nonempty keylog file paths are rejected")
	httpHuntCmd.Flags().StringVar(&hunterHTTPTLSKeylogPipe, "tls-keylog-pipe", "", "Unsupported HTTPS content mode: nonempty keylog pipe paths are rejected")

	// Bind to viper
	_ = viper.BindPFlag(hunterconfig.HTTPPortsSetting.Key, httpHuntCmd.Flags().Lookup(hunterconfig.HTTPPortsSetting.Flag))
	_ = viper.BindPFlag("hunter.http.host", httpHuntCmd.Flags().Lookup("host"))
	_ = viper.BindPFlag("hunter.http.path", httpHuntCmd.Flags().Lookup("path"))
	_ = viper.BindPFlag("hunter.http.method", httpHuntCmd.Flags().Lookup("method"))
	_ = viper.BindPFlag("hunter.http.status", httpHuntCmd.Flags().Lookup("status"))
	_ = viper.BindPFlag("hunter.http.keywords", httpHuntCmd.Flags().Lookup("keywords"))
	_ = viper.BindPFlag("hunter.http.capture_body", httpHuntCmd.Flags().Lookup("capture-body"))
	_ = viper.BindPFlag("hunter.http.max_body_size", httpHuntCmd.Flags().Lookup("max-body-size"))
	_ = viper.BindPFlag("hunter.http.tls_keylog", httpHuntCmd.Flags().Lookup("tls-keylog"))
	_ = viper.BindPFlag("hunter.http.tls_keylog_pipe", httpHuntCmd.Flags().Lookup("tls-keylog-pipe"))
}

func runHTTPHunt(cmd *cobra.Command, args []string) error {
	effective, err := resolveHunterHTTPConfig(viper.GetViper(), cmd.Flags())
	if err != nil {
		return err
	}
	logger.Info("Starting lippycat in HTTP hunter mode")

	_, securityErr := cmdutil.ResolveSecurityTransport(viper.GetViper(), eventPolicyFlags, "hunter", false)
	if securityErr != nil {
		return securityErr
	}

	// Build HTTP filter
	filterBuilder := http.NewFilterBuilder()

	common, err := resolveHunterCommonConfig(viper.GetViper(), eventPolicyFlags)
	if err != nil {
		return err
	}
	baseBPFFilter := common.BPFFilter
	filterConfig := http.FilterConfig{
		Ports:      effective.Ports,
		BaseFilter: baseBPFFilter,
	}
	effectiveBPFFilter := filterBuilder.Build(filterConfig)

	logger.Info("HTTP BPF filter configured",
		"ports", effective.Ports,
		"effective_filter", effectiveBPFFilter)

	// Get configuration (reuse flags from parent command)
	spec := protocolHunterConfigSpec("http", effectiveBPFFilter)
	spec.httpFlags = cmd.Flags()
	config, err := buildHunterConfigChecked(spec, common)
	if err != nil {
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

	logger.Info("HTTP Hunter configuration",
		"hunter_id", config.HunterID,
		"processor", config.ProcessorAddr,
		"interfaces", config.Interfaces,
		"http_ports", effective.Ports)

	if err := effective.applyForwardingConfig(&config); err != nil {
		return err
	}
	return runCatalogHunterRuntime(config, "http", hunterRuntimeHooks{
		setup: func(_ context.Context, _ context.Context, h *hunter.Hunter) (func() error, error) {
			// The constructor installs the concrete packet/event selector before
			// cached policy validation and capability publication.
			logger.Info("HTTP hunter initialized with content filtering",
				"has_host_filter", len(effective.Content.HostPatterns) > 0, "has_path_filter", len(effective.Content.URLPatterns) > 0,
				"has_method_filter", len(effective.Content.Methods) > 0, "has_keywords", len(effective.Content.Keywords) > 0,
				"capture_body", effective.CaptureBody)
			return nil, nil
		},
	})
}
