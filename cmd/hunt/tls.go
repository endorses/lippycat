//go:build hunter || all

package hunt

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var (
	// TLS-specific flags for hunter mode
	hunterTLSPorts string
)

var tlsHuntCmd = &cobra.Command{
	Use:   "tls",
	Short: "Run as TLS hunter with fingerprint filtering",
	Long: `Run lippycat in TLS hunter mode with packet or completed-handshake event forwarding.

TLS hunter mode captures TLS handshakes and forwards them to the processor
for analysis, including JA3/JA3S/JA4 fingerprinting.

Features:
- TLS ClientHello/ServerHello capture
- Port filtering (default: 443)
- JA3/JA3S/JA4 fingerprint extraction
- Efficient forwarding to processor

Note: SNI and fingerprint filtering is managed by the processor and pushed to hunters.

Example:
  lc hunt tls --processor processor:55555
  lc hunt tls --processor 192.168.1.100:55555 --interface eth0
  lc hunt tls --processor processor:55555 --tls-port 443,8443`,
	RunE: runTLSHunt,
}

func init() {
	HuntCmd.AddCommand(tlsHuntCmd)

	// TLS-specific flags (BPF-level filtering only)
	// Note: SNI and fingerprint filtering is managed by the processor and pushed to hunters
	setting := hunterconfig.TLSPortsSetting
	tlsHuntCmd.Flags().StringVar(&hunterTLSPorts, setting.Flag, setting.Default, "TLS port(s) to capture, comma-separated (default: 443)")

	// Bind to viper
	_ = viper.BindPFlag(setting.Key, tlsHuntCmd.Flags().Lookup(setting.Flag))
}

func runTLSHunt(cmd *cobra.Command, args []string) error {
	startup := takeHunterTLSStartup(cmd)
	if startup == nil {
		common, err := resolveHunterCommonConfig(viper.GetViper(), hunterCommandFlags(cmd))
		if err != nil {
			return err
		}
		startup, err = resolveHunterTLSStartup(cmd.Flags(), common)
		if err != nil {
			return err
		}
	}
	config := startup.config
	logger.Info("Starting lippycat in TLS hunter mode")
	logger.Info("TLS BPF filter configured",
		"ports", startup.ports,
		"effective_filter", config.BPFFilter)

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
		logger.Info("  Security: TLS ENABLED")
		logger.Info("  All traffic to processor will be encrypted")
		logger.Info("═══════════════════════════════════════════════════════════")
	}

	// Validate configuration
	if len(config.Processors) == 0 {
		return fmt.Errorf("processor address is required (use --processor or --processors)")
	}

	logger.Info("TLS Hunter configuration",
		"hunter_id", config.HunterID,
		"processor", config.ProcessorAddr,
		"interfaces", config.Interfaces,
		"tls_ports", startup.ports)

	// SNI and fingerprint filtering is managed by the processor and pushed to hunters via gRPC.
	hooks := hunterRuntimeHooks{}
	if startup.native != nil {
		hooks.capturePass = hunterTLSProtocolPassFactory(*startup.native)
	}
	return runCatalogHunterRuntime(config, "tls", hooks)
}
