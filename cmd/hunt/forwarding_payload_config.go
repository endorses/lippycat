//go:build hunter || all

package hunt

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/viper"
)

var hunterForwardingPayloadSetting = hunterconfig.ForwardingPayloadSetting

func resolveHunterForwardingPayload(v *viper.Viper) (uint64, error) {
	if err := v.BindEnv(hunterForwardingPayloadSetting.Key, hunterForwardingPayloadSetting.Environment); err != nil {
		return 0, fmt.Errorf("bind forwarding payload budget: %w", err)
	}
	value, _, err := hunterconfig.ResolveForwardingPayload(v)
	return value, err
}
