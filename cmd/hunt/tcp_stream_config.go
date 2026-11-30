//go:build hunter || all

package hunt

import (
	"time"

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
	hunterconfig.RegisterTCPSIPStreamLimit(cmd, &hunterTCPMaxStreams)
}

func resolveHunterMaxStreams(v *viper.Viper, flags *pflag.FlagSet) (int, error) {
	limit, _, err := hunterconfig.ResolveTCPSIPStreamLimit(v, flags)
	return limit, err
}

func bindHunterSIPIdleTimeout(v *viper.Viper, flags *pflag.FlagSet) error {
	return hunterconfig.BindTCPSIPIdle(v, flags)
}

func resolveHunterSIPIdleTimeout(v *viper.Viper, flags *pflag.FlagSet) (time.Duration, error) {
	idle, _, err := hunterconfig.ResolveTCPSIPIdle(v, flags)
	if err != nil {
		return 0, err
	}
	return idle.Effective(), nil
}
