//go:build tap || all

package tap

import (
	"context"
	"slices"

	"github.com/endorses/lippycat/internal/pkg/smsconfig"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type tapSMSKey struct{}
type tapSMSCandidate struct{ config *smsflow.Config }

func prepareTapSMS(cmd *cobra.Command) error {
	clearTapSMS(cmd)
	config, err := smsconfig.ReadConfig(viper.GetViper(), "tap.voip.sms", cmd.Flags())
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapSMSKey{}, &tapSMSCandidate{config: &config}))
	return nil
}

func clearTapSMS(cmd *cobra.Command) {
	if ctx := cmd.Context(); ctx != nil {
		if candidate, ok := ctx.Value(tapSMSKey{}).(*tapSMSCandidate); ok {
			candidate.config = nil
		}
	}
}

func tapSMSConfig(cmd *cobra.Command) (smsflow.Config, error) {
	if ctx := cmd.Context(); ctx != nil {
		if candidate, ok := ctx.Value(tapSMSKey{}).(*tapSMSCandidate); ok && candidate.config != nil {
			config := *candidate.config
			candidate.config = nil
			config.Keywords = slices.Clone(config.Keywords)
			return config, nil
		}
	}
	return smsconfig.ReadConfig(viper.GetViper(), "tap.voip.sms", cmd.Flags())
}
