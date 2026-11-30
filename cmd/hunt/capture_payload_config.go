//go:build hunter || all

package hunt

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/viper"
)

var hunterCapturePayloadSetting = hunterconfig.CapturePayloadSetting

func resolveHunterCapturePayload(v *viper.Viper) (uint64, error) {
	if err := v.BindEnv(hunterCapturePayloadSetting.Key, hunterCapturePayloadSetting.Environment); err != nil {
		return 0, fmt.Errorf("bind capture payload budget: %w", err)
	}
	value, _, err := hunterconfig.ResolveCapturePayload(v, eventPolicyFlags)
	return value, err
}
