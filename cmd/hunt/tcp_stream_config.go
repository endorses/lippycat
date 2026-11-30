//go:build hunter || all

package hunt

import (
	"errors"
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const hunterSIPIdleKey = hunterconfig.TCPSIPIdleKey
const hunterSIPIdleEnvironment = hunterconfig.TCPSIPIdleEnvironment
const hunterSIPIdleFlag = hunterconfig.TCPSIPIdleFlag

var hunterMaxStreams = hunterconfig.TCPSIPStreamLimitSetting
var errHunterMaxStreams = hunterconfig.ErrTCPSIPStreamLimit

func registerHunterMaxStreams(cmd *cobra.Command) {
	cmdutil.RegisterCountFlag(cmd.Flags(), &hunterTCPMaxStreams, hunterMaxStreams, "", "Maximum active buffered TCP SIP connections, both directions per slot (0 = unlimited)")
	previous := cmd.FlagErrorFunc()
	cmd.SetFlagErrorFunc(func(command *cobra.Command, err error) error {
		var invalid *pflag.InvalidValueError
		if errors.As(err, &invalid) && invalid.GetFlag().Name == hunterMaxStreams.Flag {
			return errHunterMaxStreams
		}
		return previous(command, err)
	})
}

func resolveHunterMaxStreams(v *viper.Viper, flags *pflag.FlagSet) (int, error) {
	limit, _, err := hunterconfig.ResolveTCPSIPStreamLimit(v, flags)
	return limit, err
}

func bindHunterSIPIdleTimeout(v *viper.Viper, flags *pflag.FlagSet) error {
	flag := flags.Lookup(hunterSIPIdleFlag)
	if flag != nil {
		if _, wrapped := flag.Value.(*hunterSIPIdleValue); !wrapped {
			flag.Value = &hunterSIPIdleValue{Value: flag.Value}
		}
		// pflag recognizes zero-duration defaults by concrete built-in type.
		// The equivalent zero spelling keeps help clean for this checked wrapper.
		if flag.DefValue == "0s" {
			flag.DefValue = "0"
		}
	}
	if err := v.BindPFlag(hunterSIPIdleKey, flag); err != nil {
		return fmt.Errorf("bind SIP TCP idle timeout: %w", err)
	}
	if err := v.BindEnv(hunterSIPIdleKey, hunterSIPIdleEnvironment); err != nil {
		return fmt.Errorf("bind SIP TCP idle environment: %w", err)
	}
	return nil
}

func resolveHunterSIPIdleTimeout(v *viper.Viper, flags *pflag.FlagSet) (time.Duration, error) {
	idle, _, err := hunterconfig.ResolveTCPSIPIdle(v, flags)
	if err != nil {
		return 0, err
	}
	return idle.Effective(), nil
}

type hunterSIPIdleValue struct{ pflag.Value }

func (v *hunterSIPIdleValue) Set(text string) error {
	if _, err := parseHunterEventSpoolMaxAge(text); err != nil {
		return hunterconfig.ErrTCPSIPIdle
	}
	return v.Value.Set(text)
}
