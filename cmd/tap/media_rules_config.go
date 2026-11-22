//go:build tap || all

package tap

import (
	"context"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type tapMediaRuleSettingsKey struct{}

func prepareTapMediaRuleSettings(cmd *cobra.Command) error {
	settings, err := cmdutil.ReadMediaRuleSettings(viper.GetViper(), "tap.voip.media_rules", mediarules.Settings{})
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapMediaRuleSettingsKey{}, settings))
	return nil
}

func tapPreparedMediaRuleSettings(cmd *cobra.Command) *mediarules.Settings {
	if ctx := cmd.Context(); ctx != nil {
		if settings, ok := ctx.Value(tapMediaRuleSettingsKey{}).(mediarules.Settings); ok {
			return &settings
		}
	}
	return nil
}

func tapMediaRuleCommandSettings(cmd *cobra.Command) (mediarules.Settings, error) {
	if prepared := tapPreparedMediaRuleSettings(cmd); prepared != nil {
		return *prepared, nil
	}
	return cmdutil.ReadMediaRuleSettings(viper.GetViper(), "tap.voip.media_rules", mediarules.Settings{})
}

func resolveTapRuntimeMediaRules(config processor.MediaRulesConfig, prepared *mediarules.Settings) (processor.MediaRulesConfig, error) {
	var err error
	if prepared != nil {
		config.Settings = *prepared
	} else {
		config.Settings, err = cmdutil.ReadMediaRuleSettings(viper.GetViper(), "tap.voip.media_rules", config.Settings)
		if err != nil {
			return processor.MediaRulesConfig{}, err
		}
	}
	// These publisher-only settings retain their existing decoder and scope.
	// Never permissively decode the shared Settings again after preflight.
	if err := cmdutil.DecodeMediaRulePublisherOptions(viper.GetViper(), "tap.voip.media_rules", &config); err != nil {
		return processor.MediaRulesConfig{}, err
	}
	return config, nil
}
