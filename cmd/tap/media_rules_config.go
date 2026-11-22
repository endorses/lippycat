//go:build tap || all

package tap

import (
	"context"
	"fmt"
	"os"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type tapMediaRuleSettingsKey struct{}

func prepareTapMediaRuleSettings(cmd *cobra.Command) error {
	config, err := resolveTapMediaRuleCommandConfig(cmd)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapMediaRuleSettingsKey{}, config))
	return nil
}
func tapPreparedMediaRuleConfig(cmd *cobra.Command) *processor.MediaRulesConfig {
	if ctx := cmd.Context(); ctx != nil {
		if config, ok := ctx.Value(tapMediaRuleSettingsKey{}).(processor.MediaRulesConfig); ok {
			config.Sources = append([]processor.MediaSourceMapping(nil), config.Sources...)
			return &config
		}
	}
	return nil
}
func tapPreparedMediaRuleSettings(cmd *cobra.Command) *mediarules.Settings {
	if config := tapPreparedMediaRuleConfig(cmd); config != nil {
		return &config.Settings
	}
	return nil
}
func tapMediaRuleCommandConfig(cmd *cobra.Command) (processor.MediaRulesConfig, error) {
	if config := tapPreparedMediaRuleConfig(cmd); config != nil {
		return *config, nil
	}
	return resolveTapMediaRuleCommandConfig(cmd)
}
func tapMediaRuleCommandSettings(cmd *cobra.Command) (mediarules.Settings, error) {
	config, err := tapMediaRuleCommandConfig(cmd)
	return config.Settings, err
}

func resolveTapMediaRuleCommandConfig(cmd *cobra.Command) (processor.MediaRulesConfig, error) {
	var config processor.MediaRulesConfig
	var err error
	config.Settings, err = cmdutil.ReadMediaRuleSettings(viper.GetViper(), "tap.voip.media_rules", config.Settings)
	if err != nil {
		return config, err
	}
	if err = cmdutil.DecodeMediaRulePublisherOptions(viper.GetViper(), "tap.voip.media_rules", &config); err != nil {
		return config, err
	}
	if cmd.Name() == "voip" {
		policies, err := tapCapturePolicies()
		if err != nil {
			return config, err
		}
		if policies.Media == voip.MediaProcessor {
			config.Enabled = true
		}
	}
	id, err := resolveTapMediaRuleProcessorID(cmd)
	if err != nil {
		return config, err
	}
	return processor.NormalizeMediaRulesConfig(config, id)
}
func resolveTapMediaRuleProcessorID(cmd *cobra.Command) (string, error) {
	selected := tapID
	if cmd.Flags().Changed("tap-id") {
		if cmd.Flags().Changed("id") {
			return "", fmt.Errorf("cannot use both --tap-id (deprecated) and --id; use --id only")
		}
		selected = tapIDDeprecated
	}
	id := cmdutil.GetStringConfig("tap.tap_id", selected)
	if id != "" {
		return id, nil
	}
	hostname, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("failed to get hostname: %w", err)
	}
	suffix := "-tap"
	switch cmd.Name() {
	case "dns", "tls", "http", "email", "voip":
		suffix = "-" + cmd.Name() + "-tap"
	}
	return hostname + suffix, nil
}
func tapMediaRuleProcessorID(cmd *cobra.Command) (string, error) {
	if config := tapPreparedMediaRuleConfig(cmd); config != nil {
		return config.ProcessorID, nil
	}
	return resolveTapMediaRuleProcessorID(cmd)
}

func resolveTapRuntimeMediaRules(config processor.MediaRulesConfig, prepared *processor.MediaRulesConfig) (processor.MediaRulesConfig, error) {
	if prepared != nil {
		config = *prepared
		config.Sources = append([]processor.MediaSourceMapping(nil), prepared.Sources...)
		return config, nil
	}
	var err error
	config.Settings, err = cmdutil.ReadMediaRuleSettings(viper.GetViper(), "tap.voip.media_rules", config.Settings)
	if err != nil {
		return processor.MediaRulesConfig{}, err
	}
	if err = cmdutil.DecodeMediaRulePublisherOptions(viper.GetViper(), "tap.voip.media_rules", &config); err != nil {
		return processor.MediaRulesConfig{}, err
	}
	return config, nil
}
