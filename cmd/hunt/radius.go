//go:build hunter || all

package hunt

import (
	"slices"

	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/radiusconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var radiusHuntCmd = &cobra.Command{Use: "radius", Short: "Capture visible RADIUS authentication and accounting UDP traffic", Long: "Capture RADIUS with exact ordinary criteria and bounded observational response association. Distributed LI release verification remains pending.", RunE: func(cmd *cobra.Command, args []string) error {
	c, err := resolvedHunterRADIUSConfig(cmd)
	if err != nil {
		return err
	}
	common, err := resolveHunterCommonConfig(viper.GetViper(), eventPolicyFlags)
	if err != nil {
		return err
	}
	// Keep the generated port clause stable for equivalent event policies.
	if common.ForwardMode == "events" {
		c.Ports = slices.Clone(c.Ports)
		slices.Sort(c.Ports)
	}
	return runHuntProtocol(cmd, args, "radius", c.BPF(common.BPFFilter), func(config *hunter.Config) {
		config.RADIUSOnly = true
		config.RADIUSPorts = c.Ports
		config.RADIUSScope = c.Scope
		config.RADIUSCorrelation = c.Correlation
		config.RADIUSMatcher = c.Matcher
	}, common)
}}

func prepareHunterRADIUSConfig(cmd *cobra.Command) error {
	return radiusconfig.Prepare(cmd, viper.GetViper())
}

func clearHunterRADIUSConfig(cmd *cobra.Command) {
	radiusconfig.ClearPrepared(cmd)
}

func resolvedHunterRADIUSConfig(cmd *cobra.Command) (radiusconfig.Config, error) {
	return radiusconfig.ResolvePrepared(cmd, viper.GetViper())
}

func init() { radiusconfig.RegisterFlags(radiusHuntCmd); HuntCmd.AddCommand(radiusHuntCmd) }
