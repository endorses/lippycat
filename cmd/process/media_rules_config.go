//go:build processor || all

package process

import (
	"context"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type processMediaRuleSettingsKey struct{}

func prepareProcessMediaRuleSettings(cmd *cobra.Command) error {
	settings, err := resolveProcessMediaRuleSettings(viper.GetViper())
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, processMediaRuleSettingsKey{}, settings))
	return nil
}
func resolveProcessMediaRuleSettings(v *viper.Viper) (mediarules.Settings, error) {
	return cmdutil.ReadMediaRuleSettings(v, "processor.voip.media_rules", mediarules.Settings{})
}
func processMediaRuleSettings(cmd *cobra.Command) (mediarules.Settings, error) {
	if ctx := cmd.Context(); ctx != nil {
		if settings, ok := ctx.Value(processMediaRuleSettingsKey{}).(mediarules.Settings); ok {
			return settings, nil
		}
	}
	return resolveProcessMediaRuleSettings(viper.GetViper())
}

// Publication-only fields retain their existing decoder and validation. Shared
// Settings are supplied from strict preflight, never weakly decoded a second time.
func processMediaRulePublication(v *viper.Viper, settings mediarules.Settings) (processor.MediaRulesConfig, error) {
	var config processor.MediaRulesConfig
	if err := cmdutil.DecodeMediaRulePublisherOptions(v, "processor.voip.media_rules", &config); err != nil {
		return config, fmt.Errorf("decode media rule publication: %w", err)
	}
	config.Settings = settings
	return config, nil
}
