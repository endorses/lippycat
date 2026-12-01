//go:build tap || all

package tap

import (
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/auth"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	// HTTP-specific flags
	httpTapPorts            string
	httpTapHost             string
	httpTapPath             string
	httpTapMethods          string
	httpTapStatusCodes      string
	httpTapUserAgent        string
	httpTapContentType      string
	httpTapHostsFile        string
	httpTapPathsFile        string
	httpTapUserAgentsFile   string
	httpTapContentTypesFile string
	httpTapKeywordsFile     string
	httpTapCaptureBody      bool
	httpTapMaxBodySize      int
	httpTapBufferBytes      int
	httpTapMaxSessions      int
	httpTapHeaderBytes      int

	// TLS decryption flags
	httpTapTLSKeylog     string
	httpTapTLSKeylogPipe string
)

var httpTapCmd = &cobra.Command{
	Use:   "http",
	Short: "Standalone HTTP capture with full processor capabilities",
	Long: `Run lippycat in standalone HTTP tap mode.

HTTP tap mode combines local HTTP-optimized capture with full processor capabilities:
- Captures and analyzes HTTP/1.x traffic from local interfaces
- Provides auto-rotating PCAP writing
- Serves TUI connections for monitoring
- Supports upstream forwarding in hierarchical mode
- Request/response tracking and correlation
- Content filtering (host, path, method, status, keywords)
- Bounded native HTTP reconstruction before content selection

Filter Options:
  --host         Match host header (glob pattern)
  --path         Match request path/URL (glob pattern)
  --method       Match HTTP methods (comma-separated, e.g., "GET,POST")
  --status       Match status codes (e.g., "404", "4xx", "400-499")
  --user-agent   Match User-Agent header (glob pattern)
  --content-type Match Content-Type header (glob pattern)
  --keywords-file Keywords for path, query, User-Agent and optional body matching

Body Capture (for keyword matching in body):
  --capture-body      Enable body content capture (default: false)
  --max-body-size     Maximum body size to capture (default: 64KB)

HTTPS content mode is unavailable. Nonempty --tls-keylog and
--tls-keylog-pipe settings are rejected before runtime startup.

Pattern Files (one pattern per line, # for comments):
  --hosts-file, --paths-file, --user-agents-file, --content-types-file

Example:
  lc tap http --interface eth0 --insecure
  lc tap http -i eth0 --auto-rotate-pcap --auto-rotate-pcap-dir /var/http/pcaps
  lc tap http -i eth0 --http-port 80,8080,3000
  lc tap http -i eth0 --host "*.example.com"
  lc tap http -i eth0 --path "/api/*"
  lc tap http -i eth0 --method "POST,PUT"
  lc tap http -i eth0 --capture-body --keywords-file keywords.txt`,
	RunE: runHTTPTap,
}

func init() {
	TapCmd.AddCommand(httpTapCmd)

	// HTTP-specific flags - single patterns
	httpTapCmd.Flags().StringVar(&httpTapPorts, "http-port", "80,8080,8000,3000,8888", "HTTP port(s) to capture, comma-separated")
	httpTapCmd.Flags().StringVar(&httpTapHost, "host", "", "Filter by host pattern (glob-style)")
	httpTapCmd.Flags().StringVar(&httpTapPath, "path", "", "Filter by path/URL pattern (glob-style)")
	httpTapCmd.Flags().StringVar(&httpTapMethods, "method", "", "Filter by HTTP methods (comma-separated)")
	httpTapCmd.Flags().StringVar(&httpTapStatusCodes, "status", "", "Filter by status codes (e.g., '404', '4xx')")
	httpTapCmd.Flags().StringVar(&httpTapUserAgent, "user-agent", "", "Filter by User-Agent pattern (glob-style)")
	httpTapCmd.Flags().StringVar(&httpTapContentType, "content-type", "", "Filter by Content-Type pattern (glob-style)")

	// HTTP filter file flags - bulk patterns
	httpTapCmd.Flags().StringVar(&httpTapHostsFile, "hosts-file", "", "Load host patterns from file (one per line)")
	httpTapCmd.Flags().StringVar(&httpTapPathsFile, "paths-file", "", "Load path patterns from file (one per line)")
	httpTapCmd.Flags().StringVar(&httpTapUserAgentsFile, "user-agents-file", "", "Load user-agent patterns from file (one per line)")
	httpTapCmd.Flags().StringVar(&httpTapContentTypesFile, "content-types-file", "", "Load content-type patterns from file (one per line)")
	httpTapCmd.Flags().StringVar(&httpTapKeywordsFile, "keywords-file", "", "Load keywords for path, query, User-Agent and optional body matching")

	// Body capture flags
	cmdutil.RegisterBoolFlag(httpTapCmd.Flags(), &httpTapCaptureBody, tapHTTPCaptureBodySetting, "", "Enable HTTP body content capture (for keyword matching)")
	cmdutil.RegisterCountFlag(httpTapCmd.Flags(), &httpTapMaxBodySize, tapHTTPBodySizeSetting, "", "Maximum body size to capture in bytes (default: 64KB)")
	for _, item := range []struct {
		setting cmdutil.CountSetting
		target  *int
		usage   string
	}{
		{tapHTTPBufferBytesSetting, &httpTapBufferBytes, "Aggregate logical native HTTP retention in bytes"},
		{tapHTTPMaxSessionsSetting, &httpTapMaxSessions, "Maximum native HTTP sessions and directional parser workers"},
		{tapHTTPHeaderBytesSetting, &httpTapHeaderBytes, "Maximum HTTP start/header/trailer bytes per message"},
	} {
		cmdutil.RegisterCountFlag(httpTapCmd.Flags(), item.target, item.setting, "", item.usage)
		_ = viper.BindPFlag(item.setting.Key, httpTapCmd.Flags().Lookup(item.setting.Flag))
	}

	// TLS decryption flags
	httpTapCmd.Flags().StringVar(&httpTapTLSKeylog, "tls-keylog", "", "Unsupported HTTPS content mode: nonempty keylog paths are rejected")
	httpTapCmd.Flags().StringVar(&httpTapTLSKeylogPipe, "tls-keylog-pipe", "", "Unsupported HTTPS content mode: nonempty keylog pipe paths are rejected")

	// Bind HTTP-specific flags to viper
	_ = viper.BindPFlag("tap.http.ports", httpTapCmd.Flags().Lookup("http-port"))
	_ = viper.BindPFlag("tap.http.host_pattern", httpTapCmd.Flags().Lookup("host"))
	_ = viper.BindPFlag("tap.http.path_pattern", httpTapCmd.Flags().Lookup("path"))
	_ = viper.BindPFlag("tap.http.methods", httpTapCmd.Flags().Lookup("method"))
	_ = viper.BindPFlag("tap.http.status_codes", httpTapCmd.Flags().Lookup("status"))
	_ = viper.BindPFlag("tap.http.user_agent_pattern", httpTapCmd.Flags().Lookup("user-agent"))
	_ = viper.BindPFlag("tap.http.content_type_pattern", httpTapCmd.Flags().Lookup("content-type"))
	_ = viper.BindPFlag("tap.http.hosts_file", httpTapCmd.Flags().Lookup("hosts-file"))
	_ = viper.BindPFlag("tap.http.paths_file", httpTapCmd.Flags().Lookup("paths-file"))
	_ = viper.BindPFlag("tap.http.user_agents_file", httpTapCmd.Flags().Lookup("user-agents-file"))
	_ = viper.BindPFlag("tap.http.content_types_file", httpTapCmd.Flags().Lookup("content-types-file"))
	_ = viper.BindPFlag("tap.http.keywords_file", httpTapCmd.Flags().Lookup("keywords-file"))
	_ = viper.BindPFlag("tap.http.capture_body", httpTapCmd.Flags().Lookup("capture-body"))
	_ = viper.BindPFlag("tap.http.max_body_size", httpTapCmd.Flags().Lookup("max-body-size"))
	_ = viper.BindPFlag("tap.http.tls_keylog", httpTapCmd.Flags().Lookup("tls-keylog"))
	_ = viper.BindPFlag("tap.http.tls_keylog_pipe", httpTapCmd.Flags().Lookup("tls-keylog-pipe"))
}

func runHTTPTap(cmd *cobra.Command, args []string) error {
	effective, err := tapHTTPCommandConfig(cmd)
	if err != nil {
		return err
	}
	logger.Info("Starting lippycat in standalone HTTP tap mode")

	security, securityErr := cmdutil.ResolveSecurityTransport(viper.GetViper(), filterStoreFlags, "tap", true)
	if securityErr != nil {
		return securityErr
	}

	// Build HTTP filter
	filterBuilder := http.NewFilterBuilder()

	baseBPFFilter := cmdutil.GetStringConfig("tap.bpf_filter", bpfFilter)
	filterConfig := http.FilterConfig{
		Ports:      effective.Ports,
		BaseFilter: baseBPFFilter,
	}
	effectiveBPFFilter := filterBuilder.Build(filterConfig)

	logger.Info("HTTP BPF filter configured",
		"ports", effective.Ports,
		"effective_filter", effectiveBPFFilter)

	// Build auto-rotate PCAP config - default for HTTP mode
	var autoRotateConfig *processor.AutoRotateConfig
	effectiveAutoRotate := cmdutil.GetBoolConfig("tap.auto_rotate_pcap.enabled", autoRotatePcapEnabled)
	if !cmd.Flags().Changed("auto-rotate-pcap") && !viper.IsSet("tap.auto_rotate_pcap.enabled") {
		// HTTP mode should default to auto-rotate PCAP enabled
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
		EnableDetection:           true, // Enable protocol detection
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

	config.HTTPAnalysis, err = effective.analysisConfig()
	if err != nil {
		return err
	}
	config.NativeHTTPRequests = http.NewContentFilter(effective.Content).HasFilters()
	runtime, err := newTapRuntime(config, effectiveBPFFilter, protocolcatalog.MustLookup("http"), tapRuntimeHooks{
		EventTransport:         tapPreparedEventTransport(cmd),
		PacketDedup:            tapPreparedPacketDedup(cmd),
		MediaRuleConfig:        tapPreparedMediaRuleConfig(cmd),
		ApplicationIPSelectors: true,
		HTTPSelection:          true,
	})
	if err != nil {
		return err
	}
	if runtime.processor.UsesNativeHTTPRequests() {
		effective.publishRequest = runtime.processor.ObserveNativeHTTPRequest
	}

	runtime.capturePass = tapHTTPProtocolPassFactory(runtime.localSource, runtime.appFilter, effective, runtime.sourceConfig.BufferSize)

	logger.Info("HTTP Tap configuration",
		"tap_id", effectiveTapID,
		"mode", runtime.mode,
		"interfaces", runtime.sourceConfig.Interfaces,
		"bpf_filter", runtime.sourceConfig.BPFFilter,
		"http_ports", effective.Ports,
		"auto_rotate_pcap", effectiveAutoRotate,
		"listen", config.ListenAddr)

	return runtime.run("HTTP Tap node", config)
}
