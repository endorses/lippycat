//go:build processor || all

package process

import (
	"context"
	"fmt"
	"os"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/mediarules"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type processMediaRuleSettingsKey struct{}

func prepareProcessMediaRuleSettings(cmd *cobra.Command) error {
	config, err := resolveProcessMediaRuleConfig(cmd)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, processMediaRuleSettingsKey{}, config))
	return nil
}
func resolveProcessMediaRuleSettings(v *viper.Viper) (mediarules.Settings, error) {
	return cmdutil.ReadMediaRuleSettings(v, "processor.voip.media_rules", mediarules.Settings{})
}
func processMediaRuleConfig(cmd *cobra.Command) (processor.MediaRulesConfig, error) {
	if ctx := cmd.Context(); ctx != nil {
		if config, ok := ctx.Value(processMediaRuleSettingsKey{}).(processor.MediaRulesConfig); ok {
			config.Sources = append([]processor.MediaSourceMapping(nil), config.Sources...)
			return config, nil
		}
	}
	return resolveProcessMediaRuleConfig(cmd)
}
func processMediaRuleSettings(cmd *cobra.Command) (mediarules.Settings, error) {
	config, err := processMediaRuleConfig(cmd)
	return config.Settings, err
}
func resolveProcessMediaRuleConfig(cmd *cobra.Command) (processor.MediaRulesConfig, error) {
	settings, err := resolveProcessMediaRuleSettings(viper.GetViper())
	if err != nil {
		return processor.MediaRulesConfig{}, err
	}
	config, err := processMediaRulePublication(viper.GetViper(), settings)
	if err != nil {
		return config, err
	}
	idValue := processorID
	if cmd.Flags().Changed("processor-id") {
		if cmd.Flags().Changed("id") {
			return config, fmt.Errorf("cannot use both --processor-id (deprecated) and --id; use --id only")
		}
		idValue = processorIDDeprecated
	}
	id := cmdutil.GetStringConfig("processor.processor_id", idValue)
	if id == "" {
		id, err = os.Hostname()
		if err != nil {
			return config, fmt.Errorf("failed to get hostname: %w", err)
		}
	}
	return processor.NormalizeMediaRulesConfig(config, id)
}

// Build one strict publication candidate without re-decoding shared settings.
func processMediaRulePublication(v *viper.Viper, settings mediarules.Settings) (processor.MediaRulesConfig, error) {
	config := processor.MediaRulesConfig{Settings: settings}
	if err := cmdutil.DecodeMediaRulePublisherOptions(v, "processor.voip.media_rules", &config); err != nil {
		return config, fmt.Errorf("decode media rule publication: %w", err)
	}
	return config, nil
}
