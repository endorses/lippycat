//go:build tap || all

package tap

import (
	"context"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	tapMaxHuntersSetting = cmdutil.CountSetting{
		Key: "tap.max_hunters", Flag: "max-hunters", Environment: "LIPPYCAT_TAP_MAX_HUNTERS", EnvironmentPrefix: "LIPPYCAT",
	}
	tapMaxSubscribersSetting = cmdutil.CountSetting{
		Key: "tap.max_subscribers", Flag: "max-subscribers", Environment: "LIPPYCAT_TAP_MAX_SUBSCRIBERS", EnvironmentPrefix: "LIPPYCAT",
		Default: constants.DefaultMaxSubscribers,
	}
)

type tapManagementLimits struct {
	maxHunters, maxSubscribers int
}

type tapManagementLimitsKey struct{}

func registerTapManagementLimitFlags(flags *pflag.FlagSet) {
	var maxHunters, maxSubscribers int
	cmdutil.RegisterCountFlag(flags, &maxHunters, tapMaxHuntersSetting, "", "Maximum concurrent hunter connections (0 = unlimited)")
	cmdutil.RegisterCountFlag(flags, &maxSubscribers, tapMaxSubscribersSetting, "", "Maximum concurrent TUI subscribers (0 = unlimited)")
}

func resolveTapManagementLimits(v *viper.Viper, flags *pflag.FlagSet) (tapManagementLimits, error) {
	hunters, err := tapMaxHuntersSetting.Resolve(v, flags)
	if err != nil {
		return tapManagementLimits{}, err
	}
	subscribers, err := tapMaxSubscribersSetting.Resolve(v, flags)
	if err != nil {
		return tapManagementLimits{}, err
	}
	return tapManagementLimits{maxHunters: hunters, maxSubscribers: subscribers}, nil
}

func prepareTapManagementLimits(cmd *cobra.Command) error {
	limits, err := resolveTapManagementLimits(viper.GetViper(), filterStoreFlags)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapManagementLimitsKey{}, limits))
	return nil
}

func tapManagementLimitsForCommand(cmd *cobra.Command) (tapManagementLimits, error) {
	if ctx := cmd.Context(); ctx != nil {
		if limits, prepared := ctx.Value(tapManagementLimitsKey{}).(tapManagementLimits); prepared {
			return limits, nil
		}
	}
	return resolveTapManagementLimits(viper.GetViper(), filterStoreFlags)
}

func applyTapManagementLimits(cmd *cobra.Command, config *processor.Config) error {
	limits, err := tapManagementLimitsForCommand(cmd)
	if err != nil {
		return err
	}
	config.MaxHunters = limits.maxHunters
	config.MaxSubscribers = limits.maxSubscribers
	return nil
}
