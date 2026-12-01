//go:build hunter || all

package hunt

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

func bindHunterPatternConfig(v *viper.Viper, flags *pflag.FlagSet) error {
	for _, setting := range []struct{ key, flag, environment string }{
		{hunterconfig.PatternAlgorithmSetting.Key, hunterconfig.PatternAlgorithmSetting.Flag, hunterconfig.PatternAlgorithmSetting.Environment},
		{hunterconfig.PatternBufferSetting.Key, hunterconfig.PatternBufferSetting.Flag, hunterconfig.PatternBufferSetting.Environment},
	} {
		if err := v.BindPFlag(setting.key, flags.Lookup(setting.flag)); err != nil {
			return fmt.Errorf("bind hunter pattern setting: %w", err)
		}
		if err := v.BindEnv(setting.key, setting.environment); err != nil {
			return fmt.Errorf("bind hunter pattern environment: %w", err)
		}
	}
	return nil
}
