//go:build hunter || all

package hunt

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
)

var hunterCapturePayloadSetting = cmdutil.Uint64Setting{Key: "hunter.capture_payload_bytes", Environment: "LIPPYCAT_HUNTER_CAPTURE_PAYLOAD_BYTES", Default: capture.DefaultInputPayloadBytes}

func resolveHunterCapturePayload(v *viper.Viper) (uint64, error) {
	if err := v.BindEnv(hunterCapturePayloadSetting.Key, hunterCapturePayloadSetting.Environment); err != nil {
		return 0, fmt.Errorf("bind capture payload budget: %w", err)
	}
	value, err := hunterCapturePayloadSetting.Resolve(v, nil)
	if err != nil {
		return 0, err
	}
	if value == 0 {
		return 0, fmt.Errorf("%s must be positive retained input bytes", hunterCapturePayloadSetting.Key)
	}
	return value, nil
}
