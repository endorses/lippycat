//go:build hunter || all

package hunt

import (
	"errors"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

func registerHunterShutdownFlags(flags *pflag.FlagSet) {
	var drain, total int
	cmdutil.RegisterCountFlag(flags, &drain, hunterconfig.ShutdownDrainTimeoutSetting, "", "Selected-output drain budget during shutdown, in milliseconds")
	cmdutil.RegisterCountFlag(flags, &total, hunterconfig.ShutdownTimeoutSetting, "", "Total hunter shutdown budget, in milliseconds")
	for _, setting := range []cmdutil.CountSetting{hunterconfig.ShutdownDrainTimeoutSetting, hunterconfig.ShutdownTimeoutSetting} {
		flag := flags.Lookup(setting.Flag)
		flag.Value = &hunterShutdownCountFlag{Value: flag.Value, key: setting.Key}
	}
}

func bindHunterShutdownSettings(v *viper.Viper, flags *pflag.FlagSet) error {
	for _, s := range []cmdutil.CountSetting{hunterconfig.ShutdownDrainTimeoutSetting, hunterconfig.ShutdownTimeoutSetting} {
		if flags != nil && flags.Lookup(s.Flag) != nil {
			if err := v.BindPFlag(s.Key, flags.Lookup(s.Flag)); err != nil {
				return fmt.Errorf("bind %s: %w", s.Key, err)
			}
		}
		if err := v.BindEnv(s.Key, s.Environment); err != nil {
			return fmt.Errorf("bind %s environment: %w", s.Key, err)
		}
	}
	return nil
}

// Keep rejected raw CLI values out of Cobra's automatically wrapped errors.
type hunterShutdownSettingError struct{ key string }

func (e *hunterShutdownSettingError) Error() string {
	return e.key + " must be positive integer milliseconds within the platform int and duration range"
}

type hunterShutdownCountFlag struct {
	pflag.Value
	key string
}

func (f *hunterShutdownCountFlag) Set(text string) error {
	if err := f.Value.Set(text); err != nil {
		return &hunterShutdownSettingError{key: f.key}
	}
	if f.Value.String() == "0" {
		return &hunterShutdownSettingError{key: f.key}
	}
	return nil
}
func installHunterShutdownFlagErrors(command *cobra.Command) {
	previous := command.FlagErrorFunc()
	command.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		var setting *hunterShutdownSettingError
		if errors.As(err, &setting) {
			return setting
		}
		return previous(cmd, err)
	})
}
