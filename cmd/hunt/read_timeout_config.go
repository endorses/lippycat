//go:build hunter || all

package hunt

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/viper"
)

var hunterReadTimeoutSetting = hunterconfig.ReadTimeoutSetting

const hunterLegacyReadTimeoutEnvironment = hunterconfig.LegacyReadTimeoutEnvironment

func resolveHunterReadTimeout(v *viper.Viper) (int, error) {
	if err := v.BindEnv(hunterReadTimeoutSetting.Key, hunterReadTimeoutSetting.Environment, hunterLegacyReadTimeoutEnvironment); err != nil {
		return 0, fmt.Errorf("bind capture read timeout: %w", err)
	}
	value, _, err := hunterconfig.ResolveReadTimeout(v)
	return value, err
}
