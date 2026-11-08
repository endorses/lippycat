//go:build hunter || all

package hunt

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/spf13/viper"
)

var hunterForwardingPayloadSetting = cmdutil.Uint64Setting{
	Key:         "hunter.forwarding_payload_bytes",
	Environment: "LIPPYCAT_HUNTER_FORWARDING_PAYLOAD_BYTES",
	Default:     payloadbudget.DefaultBytes,
}

func resolveHunterForwardingPayload(v *viper.Viper) (uint64, error) {
	if err := v.BindEnv(hunterForwardingPayloadSetting.Key, hunterForwardingPayloadSetting.Environment); err != nil {
		return 0, fmt.Errorf("bind forwarding payload budget: %w", err)
	}
	value, err := hunterForwardingPayloadSetting.Resolve(v, nil)
	if err != nil {
		return 0, err
	}
	if value == 0 {
		return 0, fmt.Errorf("%s must be positive retained queue payload bytes", hunterForwardingPayloadSetting.Key)
	}
	return value, nil
}
