//go:build tap || all

package tap

import (
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func validateTapSecurity(cmd *cobra.Command) error {
	security, err := cmdutil.ResolveSecurityTransport(viper.GetViper(), filterStoreFlags, "tap", true)
	if err != nil {
		return err
	}
	config := processor.Config{
		TLSEnabled:    !security.Insecure,
		TLSClientAuth: security.ClientAuth,
		TLSCertFile:   cmdutil.GetStringConfig("tap.tls.cert_file", tlsCertFile),
		TLSKeyFile:    cmdutil.GetStringConfig("tap.tls.key_file", tlsKeyFile),
		TLSCAFile:     cmdutil.GetStringConfig("tap.tls.ca_file", tlsCAFile),
	}
	if err := applyTapUpstreamConfig(cmd, &config); err != nil {
		return err
	}
	return processor.ValidateSecurityConfig(config)
}
