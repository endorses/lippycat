//go:build cli || all

package show

import (
	"encoding/json"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/configdiag"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var configCmd = newConfigCommand()

func newConfigCommand() *cobra.Command {
	var effective bool
	var source, protocol string
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Display local configuration without credential values",
		Long: `Show local configuration as JSON, redacting inline credentials.

Use --effective to resolve common hunter resources from the current configuration
and environment. --source selects live or offline applicability. Use --protocol
to include resources specific to voip, dns, http, tls, email or radius. The command resolves
settings locally. Capture backend measurements become available when the capture
process activates.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !effective && cmd.Flags().Changed("source") {
				return fmt.Errorf("--source requires --effective")
			}
			if !effective && cmd.Flags().Changed("protocol") {
				return fmt.Errorf("--protocol requires --effective")
			}
			if source != "live" && source != "offline" {
				return fmt.Errorf("--source must be live or offline")
			}
			var data []byte
			var err error
			if effective {
				resolve := hunterconfig.Resolve
				switch protocol {
				case "common":
				case "voip":
					resolve = hunterconfig.ResolveVoIP
				case "dns":
					resolve = hunterconfig.ResolveDNS
				case "http":
					resolve = hunterconfig.ResolveHTTP
				case "tls":
					resolve = hunterconfig.ResolveTLS
				case "email":
					resolve = hunterconfig.ResolveEmail
				case "radius":
					resolve = hunterconfig.ResolveRADIUS
				default:
					return fmt.Errorf("--protocol must be common, voip, dns, http, tls, email or radius")
				}
				resources, resolveErr := resolve(viper.GetViper(), nil)
				if resolveErr != nil {
					return resolveErr
				}
				report, reportErr := resources.Report(source)
				if reportErr != nil {
					return reportErr
				}
				data, err = json.MarshalIndent(report, "", "  ")
			} else {
				data, err = configdiag.Marshal(viper.AllSettings())
			}
			if err != nil {
				return fmt.Errorf("cannot serialize configuration diagnostics")
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), string(data)); err != nil {
				return fmt.Errorf("cannot write configuration diagnostics")
			}
			return nil
		},
	}
	cmdutil.RegisterBoolFlag(cmd.Flags(), &effective, cmdutil.BoolSetting{Key: "show.config.effective", Flag: "effective"}, "", "Resolve common hunter resources with units, scope and applicability")
	cmd.Flags().StringVar(&source, "source", "live", "Capture context for --effective: live or offline")
	cmd.Flags().StringVar(&protocol, "protocol", "common", "Hunter resource context for --effective: common, voip, dns, http, tls, email or radius")
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, _ error) error {
		return fmt.Errorf("invalid configuration diagnostic flags")
	})
	return cmd
}
