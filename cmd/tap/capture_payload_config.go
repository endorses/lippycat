//go:build tap || all

package tap

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
)

var tapCapturePayloadSetting = cmdutil.Uint64Setting{Key: "tap.capture_payload_bytes", Flag: "capture-payload-bytes", Environment: "LIPPYCAT_TAP_CAPTURE_PAYLOAD_BYTES", EnvironmentPrefix: "LIPPYCAT", Default: capture.DefaultInputPayloadBytes}

func resolveTapCapturePayload(v *viper.Viper) (uint64, error) {
	if err := v.BindEnv(tapCapturePayloadSetting.Key, tapCapturePayloadSetting.Environment); err != nil {
		return 0, fmt.Errorf("bind capture payload budget: %w", err)
	}
	value, err := tapCapturePayloadSetting.Resolve(v, filterStoreFlags)
	if err != nil {
		return 0, err
	}
	if value == 0 {
		return 0, fmt.Errorf("%s must be positive retained input bytes", tapCapturePayloadSetting.Key)
	}
	return value, nil
}
