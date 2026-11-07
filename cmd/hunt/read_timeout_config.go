//go:build hunter || all

package hunt

import (
	"fmt"
	"os"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
)

var hunterReadTimeoutSetting = cmdutil.CountSetting{Key: "pcap_timeout_ms", Environment: "LIPPYCAT_PCAP_TIMEOUT_MS", Default: pcaptypes.DefaultPcapReadTimeoutMS}

const hunterLegacyReadTimeoutEnvironment = "PCAP_TIMEOUT_MS"

func resolveHunterReadTimeout(v *viper.Viper) (int, error) {
	if err := v.BindEnv(hunterReadTimeoutSetting.Key, hunterReadTimeoutSetting.Environment, hunterLegacyReadTimeoutEnvironment); err != nil {
		return 0, fmt.Errorf("bind capture read timeout: %w", err)
	}
	setting := hunterReadTimeoutSetting
	if _, canonical := os.LookupEnv(setting.Environment); !canonical {
		if _, legacy := os.LookupEnv(hunterLegacyReadTimeoutEnvironment); legacy {
			setting.Environment = hunterLegacyReadTimeoutEnvironment
		}
	}
	milliseconds, err := setting.Resolve(v, nil)
	if err != nil {
		return 0, err
	}
	if _, err := pcaptypes.ResolveReadTimeout(milliseconds); err != nil {
		return 0, err
	}
	return milliseconds, nil
}
