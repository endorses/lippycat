//go:build processor || all

package process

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
	intent, err := cmdutil.ResolveEventDestinationAccess(viper.GetViper(), eventTransportFlags, "processor")
	if err != nil {
		return err
	}
	if !intent.Explicit {
		return nil
	}
	binding, err := cmdutil.ResolveEventDestination(viper.GetViper(), eventTransportFlags, "processor")
	if err != nil {
		return err
	}
	security, err := cmdutil.ResolveSecurityTransport(viper.GetViper(), filterStoreFlags, "processor", true)
	if err != nil {
		return err
	}
	config := processor.Config{
		TLSEnabled:                     !security.Insecure,
		TLSCertFile:                    cmdutil.GetStringConfig("processor.tls.cert_file", tlsCertFile),
		TLSKeyFile:                     cmdutil.GetStringConfig("processor.tls.key_file", tlsKeyFile),
		UpstreamEventDestination:       binding,
		UpstreamEventDestinationAccess: intent,
		UpstreamForwardMode:            strings.ToLower(viper.GetString("processor.forward_mode")),
		UpstreamEventSpoolDirectory:    viper.GetString("processor.events.spool.dir"),
		UpstreamEventFallbackToPackets: viper.GetBool("processor.events.fallback_to_packets"),
	}
	if err := applyProcessUpstreamConfig(cmd, &config); err != nil {
		return err
	}
	return processor.ValidateEventDestinationConfig(config)
}
