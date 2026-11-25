//go:build hunter || all

package hunt

import (
	"context"
	"slices"

	"github.com/endorses/lippycat/internal/pkg/smsconfig"
	"github.com/endorses/lippycat/internal/pkg/smsflow"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type hunterSMSKey struct{}
type hunterSMSCandidate struct{ config *smsflow.Config }

func prepareHunterSMS(cmd *cobra.Command) error {
	clearHunterSMS(cmd)
	config, err := smsconfig.ReadConfig(viper.GetViper(), "hunter.voip.sms", cmd.Flags())
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, hunterSMSKey{}, &hunterSMSCandidate{config: &config}))
	return nil
}

func clearHunterSMS(cmd *cobra.Command) {
	if ctx := cmd.Context(); ctx != nil {
		if candidate, ok := ctx.Value(hunterSMSKey{}).(*hunterSMSCandidate); ok {
			candidate.config = nil
		}
	}
}

func hunterSMSConfig(cmd *cobra.Command) (smsflow.Config, error) {
	if ctx := cmd.Context(); ctx != nil {
		if candidate, ok := ctx.Value(hunterSMSKey{}).(*hunterSMSCandidate); ok && candidate.config != nil {
			config := *candidate.config
			candidate.config = nil
			config.Keywords = slices.Clone(config.Keywords)
			return config, nil
		}
	}
	return smsconfig.ReadConfig(viper.GetViper(), "hunter.voip.sms", cmd.Flags())
}
