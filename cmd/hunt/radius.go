//go:build hunter || all

package hunt

import (
	"context"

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
	return runHuntProtocol(cmd, args, "radius", c.BPF(common.BPFFilter), func(config *hunter.Config) {
		config.RADIUSOnly = true
		config.RADIUSPorts = c.Ports
		config.RADIUSScope = c.Scope
		config.RADIUSCorrelation = c.Correlation
		config.RADIUSMatcher = c.Matcher
	}, common)
}}

type hunterRADIUSConfigKey struct{}

type hunterRADIUSCandidate struct {
	config *radiusconfig.Config
}

// Resolve the complete command candidate before debug startup. Keep it on this
// execution's context so runtime consumes the checked ports, criteria and limits
// without sampling mutable configuration again.
func prepareHunterRADIUSConfig(cmd *cobra.Command) error {
	clearHunterRADIUSConfig(cmd)
	c, err := radiusconfig.Resolve(cmd, viper.GetViper())
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, hunterRADIUSConfigKey{}, &hunterRADIUSCandidate{config: &c}))
	return nil
}

func clearHunterRADIUSConfig(cmd *cobra.Command) {
	if ctx := cmd.Context(); ctx != nil {
		if candidate, ok := ctx.Value(hunterRADIUSConfigKey{}).(*hunterRADIUSCandidate); ok {
			candidate.config = nil
		}
	}
}

func resolvedHunterRADIUSConfig(cmd *cobra.Command) (radiusconfig.Config, error) {
	if ctx := cmd.Context(); ctx != nil {
		if candidate, ok := ctx.Value(hunterRADIUSConfigKey{}).(*hunterRADIUSCandidate); ok && candidate.config != nil {
			c := *candidate.config
			// The candidate belongs to one runtime entry. A later direct entry
			// on a reused Cobra command must resolve its own current settings.
			candidate.config = nil
			return c, nil
		}
	}
	// Direct runtime entry retains the same checked resolver without requiring
	// Cobra's pre-run hook.
	return radiusconfig.Resolve(cmd, viper.GetViper())
}

func init() { radiusconfig.RegisterFlags(radiusHuntCmd); HuntCmd.AddCommand(radiusHuntCmd) }
