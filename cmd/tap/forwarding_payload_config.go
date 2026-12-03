//go:build tap || all

package tap

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/spf13/viper"
)

var tapForwardingPayloadSetting = cmdutil.Uint64Setting{
	Key:               "tap.forwarding_payload_bytes",
	Environment:       "LIPPYCAT_TAP_FORWARDING_PAYLOAD_BYTES",
	EnvironmentPrefix: "LIPPYCAT",
	Default:           payloadbudget.DefaultBytes,
}

func resolveTapForwardingPayload(v *viper.Viper) (uint64, error) {
	if err := v.BindEnv(tapForwardingPayloadSetting.Key, tapForwardingPayloadSetting.Environment); err != nil {
		return 0, fmt.Errorf("bind forwarding payload budget: %w", err)
	}
	value, err := tapForwardingPayloadSetting.Resolve(v, nil)
	if err != nil {
		return 0, err
	}
	if value == 0 {
		return 0, fmt.Errorf("%s must be positive retained queue payload bytes", tapForwardingPayloadSetting.Key)
	}
	return value, nil
}
