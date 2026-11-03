//go:build tui || all

package watch

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"os"
)

// WatchCmd is the base watch command that provides interactive TUI monitoring.
// If no subcommand is specified, it defaults to live mode.
var WatchCmd = &cobra.Command{
	Use:   "watch",
	Short: "Monitor traffic (TUI)",
	Long: `Start lippycat with an interactive terminal user interface for monitoring.

TLS is enabled by default for remote connections. Use --insecure for local testing.

Subcommands:
  live    - Live capture from network interface (default)
  file    - Analyze PCAP file
  remote  - Monitor remote hunter/processor nodes

Examples:
  lc watch                          # Live capture (default)
  lc watch live -i eth0             # Live capture on eth0
  lc watch file capture.pcap
  lc watch remote -P processor.example.com:55555 --tls-ca ca.crt
  lc watch remote -n nodes.yaml --tls-ca ca.crt
  lc watch remote -P localhost:55555 --insecure  # Local testing only`,
	PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
		if _, err := detector.ResolveLimits(viper.GetViper()); err != nil {
			return err
		}
		if err := capture.ValidateIPDefragConfig(); err != nil {
			return err
		}
		if err := configureTLSViper(cmd); err != nil {
			return err
		}
		eventconfig.Bind(cmd.InheritedFlags())
		eventconfig.Bind(cmd.Flags())
		return eventconfig.FromViper(viper.GetViper()).Validate()
	},
	PreRunE: func(_ *cobra.Command, _ []string) error {
		if err := capture.ValidatePacketBufferConfig(); err != nil {
			return err
		}
		if err := capture.ValidateIPDefragConfig(); err != nil {
			return err
		}
		_, err := detector.InitDefaultChecked()
		return err
	},
	Run: func(cmd *cobra.Command, args []string) {
		// Default to live mode if no subcommand is specified
		runLive(cmd, args)
	},
}

// Shared flags across all watch modes
var (
	securityFlags *pflag.FlagSet
	bufferSize    int
	maxCalls      int

	// TLS flags (TLS is enabled by default unless --insecure is set)
	insecureAllowed   bool
	tlsCAFile         string
	tlsCertFile       string
	tlsKeyFile        string
	tlsSkipVerify     bool
	tlsServerOverride string
)

func init() {
	securityFlags = WatchCmd.PersistentFlags()
	cmdutil.InstallSecurityFlagErrors(WatchCmd)
	_ = viper.BindEnv("watch.insecure", "LIPPYCAT_WATCH_INSECURE")
	_ = viper.BindEnv("watch.tls.skip_verify", "LIPPYCAT_WATCH_TLS_SKIP_VERIFY")
	eventconfig.Register(WatchCmd.PersistentFlags())
	// Add subcommands
	WatchCmd.AddCommand(liveCmd)
	WatchCmd.AddCommand(fileCmd)
	WatchCmd.AddCommand(remoteCmd)

	// Shared flags (inherited by subcommands)
	WatchCmd.PersistentFlags().IntVar(&bufferSize, "buffer-size", 10000, "live/remote packet ring and default event capacity; does not limit offline packets or events")
	WatchCmd.PersistentFlags().IntVar(&maxCalls, "max-calls", 5000, "maximum number of VoIP calls to keep in memory")

	// Offline limits are shared by the ready dataset and its replacement.
	WatchCmd.PersistentFlags().String("offline-session-dir", os.TempDir(), "parent directory for private offline dataset storage")
	WatchCmd.PersistentFlags().String("offline-backing-policy", "source", "offline packet backing: source (keep inputs unchanged) or snapshot (validated private copies)")
	WatchCmd.PersistentFlags().Uint64("offline-max-disk-bytes", 4<<30, "maximum combined offline sorting, dataset and query disk bytes")
	WatchCmd.PersistentFlags().Uint64("offline-cache-bytes", 64<<20, "maximum offline display cache and read allocation bytes")
	WatchCmd.PersistentFlags().Uint64("offline-max-record-bytes", 8<<20, "maximum encoded offline packet or event record bytes")
	WatchCmd.PersistentFlags().Uint32("offline-max-sources", 64, "maximum simultaneous offline input files (up to 64)")
	for key, flag := range map[string]string{
		"session_dir":      "offline-session-dir",
		"backing_policy":   "offline-backing-policy",
		"max_disk_bytes":   "offline-max-disk-bytes",
		"cache_bytes":      "offline-cache-bytes",
		"max_record_bytes": "offline-max-record-bytes",
		"max_sources":      "offline-max-sources",
	} {
		if err := viper.BindPFlag("watch.offline."+key, WatchCmd.PersistentFlags().Lookup(flag)); err != nil {
			panic(err)
		}
	}

	// TLS configuration (enabled by default unless --insecure)
	cmdutil.RegisterSecurityBoolFlag(WatchCmd.PersistentFlags(), &insecureAllowed, "insecure", "watch.insecure", "allow insecure connections without TLS (testing only)")
	WatchCmd.PersistentFlags().StringVar(&tlsCAFile, "tls-ca", "", "path to CA certificate for server verification")
	WatchCmd.PersistentFlags().StringVar(&tlsCertFile, "tls-cert", "", "path to client TLS certificate (for mutual TLS)")
	WatchCmd.PersistentFlags().StringVar(&tlsKeyFile, "tls-key", "", "path to client TLS key (for mutual TLS)")
	cmdutil.RegisterSecurityBoolFlag(WatchCmd.PersistentFlags(), &tlsSkipVerify, "tls-skip-verify", "watch.tls.skip_verify", "skip TLS certificate verification (INSECURE - testing only)")
	WatchCmd.PersistentFlags().StringVar(&tlsServerOverride, "tls-server-name", "", "override server name for TLS verification")

	_ = viper.BindPFlag("watch.buffer_size", WatchCmd.PersistentFlags().Lookup("buffer-size"))
	_ = viper.BindPFlag("watch.max_calls", WatchCmd.PersistentFlags().Lookup("max-calls"))

	// Bind TLS flags to viper for config file support
	_ = viper.BindPFlag("watch.insecure", WatchCmd.PersistentFlags().Lookup("insecure"))
	_ = viper.BindPFlag("watch.tls.ca_file", WatchCmd.PersistentFlags().Lookup("tls-ca"))
	_ = viper.BindPFlag("watch.tls.cert_file", WatchCmd.PersistentFlags().Lookup("tls-cert"))
	_ = viper.BindPFlag("watch.tls.key_file", WatchCmd.PersistentFlags().Lookup("tls-key"))
	_ = viper.BindPFlag("watch.tls.skip_verify", WatchCmd.PersistentFlags().Lookup("tls-skip-verify"))
	_ = viper.BindPFlag("watch.tls.server_name_override", WatchCmd.PersistentFlags().Lookup("tls-server-name"))
}

// configureTLSViper sets TLS configuration in viper for use by TUI components.
// This allows switching to remote mode from within the TUI with proper TLS settings.
func configureTLSViper(cmd *cobra.Command) error {
	security, err := cmdutil.ResolveSecurityTransport(viper.GetViper(), securityFlags, "watch", false)
	if err != nil {
		return err
	}
	viper.Set("watch.tls.enabled", !security.Insecure)
	viper.Set("watch.tls.skip_verify", security.SkipVerify)

	if cmd.Flags().Changed("tls-ca") {
		viper.Set("watch.tls.ca_file", tlsCAFile)
	}
	if cmd.Flags().Changed("tls-cert") {
		viper.Set("watch.tls.cert_file", tlsCertFile)
	}
	if cmd.Flags().Changed("tls-key") {
		viper.Set("watch.tls.key_file", tlsKeyFile)
	}
	if cmd.Flags().Changed("tls-server-name") {
		viper.Set("watch.tls.server_name_override", tlsServerOverride)
	}
	return nil
}
