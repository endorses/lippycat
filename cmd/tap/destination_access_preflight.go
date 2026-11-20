//go:build tap || all

package tap

import (
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"strings"
)

// validateEventAccessIntent rejects ineffective explicit controls before any
// debug listener starts. The full constructor repeats validation before stores.
func validateEventAccessIntent(cmd *cobra.Command) error {
	intent, err := cmdutil.ResolveEventDestinationAccess(viper.GetViper(), eventTransportFlags, "tap")
	if err != nil {
		return err
	}
	if !intent.Explicit {
		return nil
	}
	binding, err := cmdutil.ResolveEventDestination(viper.GetViper(), eventTransportFlags, "tap")
	if err != nil {
		return err
	}
	security, err := cmdutil.ResolveSecurityTransport(viper.GetViper(), filterStoreFlags, "tap", true)
	if err != nil {
		return err
	}
	config := processor.Config{
		TLSEnabled:                     !security.Insecure,
		TLSCertFile:                    cmdutil.GetStringConfig("tap.tls.cert_file", tlsCertFile),
		TLSKeyFile:                     cmdutil.GetStringConfig("tap.tls.key_file", tlsKeyFile),
		UpstreamEventDestination:       binding,
		UpstreamEventDestinationAccess: intent,
		UpstreamForwardMode:            strings.ToLower(viper.GetString("tap.forward_mode")),
		UpstreamEventSpoolDirectory:    viper.GetString("tap.events.spool.dir"),
		UpstreamEventFallbackToPackets: viper.GetBool("tap.events.fallback_to_packets"),
	}
	if err := applyTapUpstreamConfig(cmd, &config); err != nil {
		return err
	}
	return processor.ValidateEventDestinationConfig(config)
}
