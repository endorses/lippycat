//go:build tap || all

package tap

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const defaultTapCommandTimeout = 30 * time.Second

var tapCommandTimeoutSetting = cmdutil.StringSetting{
	Key: "tap.command_timeout", Flag: "command-timeout", Environment: "LIPPYCAT_TAP_COMMAND_TIMEOUT",
	Default: defaultTapCommandTimeout.String(), EnvironmentPrefix: "LIPPYCAT",
}

var tapCommandConcurrencySetting = cmdutil.CountSetting{
	Key: "tap.command_concurrency", Flag: "command-concurrency", Environment: "LIPPYCAT_TAP_COMMAND_CONCURRENCY",
	Default: 10, EnvironmentPrefix: "LIPPYCAT",
}

type tapCommandHookLimits struct {
	timeout     time.Duration
	concurrency int
}

type tapCommandHookLimitsKey struct{}

func registerTapCommandHookLimitFlags(cmd *cobra.Command) {
	flags := cmd.PersistentFlags()
	flags.String(tapCommandTimeoutSetting.Flag, tapCommandTimeoutSetting.Default, "Timeout for command execution")
	var concurrency int
	cmdutil.RegisterCountFlag(flags, &concurrency, tapCommandConcurrencySetting, "", "Maximum concurrent command executions")
	previous := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(command *cobra.Command, err error) error {
		var invalid *pflag.InvalidValueError
		if errors.As(err, &invalid) && invalid.GetFlag().Name == tapCommandConcurrencySetting.Flag {
			return invalid.Unwrap()
		}
		return previous(command, err)
	})
}

func resolveTapCommandHookLimits(v *viper.Viper, flags *pflag.FlagSet) (tapCommandHookLimits, error) {
	text, err := tapCommandTimeoutSetting.Resolve(v, flags)
	if err != nil {
		return tapCommandHookLimits{}, err
	}
	timeout, err := time.ParseDuration(text)
	if err != nil || strings.HasPrefix(text, "-") || timeout == 0 && strings.ContainsAny(text, "123456789") {
		return tapCommandHookLimits{}, fmt.Errorf("%s must be a nonnegative Go duration within range or zero", tapCommandTimeoutSetting.Key)
	}
	if timeout == 0 {
		timeout = defaultTapCommandTimeout
	}

	concurrency, err := tapCommandConcurrencySetting.Resolve(v, flags)
	if err != nil {
		return tapCommandHookLimits{}, err
	}
	if concurrency == 0 {
		concurrency = tapCommandConcurrencySetting.Default
	}
	return tapCommandHookLimits{timeout: timeout, concurrency: concurrency}, nil
}

func prepareTapCommandHookLimits(cmd *cobra.Command) error {
	limits, err := resolveTapCommandHookLimits(viper.GetViper(), filterStoreFlags)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapCommandHookLimitsKey{}, limits))
	return nil
}

func tapCommandHookLimitsForCommand(cmd *cobra.Command) (tapCommandHookLimits, error) {
	if ctx := cmd.Context(); ctx != nil {
		if limits, prepared := ctx.Value(tapCommandHookLimitsKey{}).(tapCommandHookLimits); prepared {
			return limits, nil
		}
	}
	return resolveTapCommandHookLimits(viper.GetViper(), filterStoreFlags)
}
