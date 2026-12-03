package cmdutil

import (
	"fmt"
	"math"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// ResolveOfflinePassCount preserves omission for live capture. An explicit
// count always requires file input; counts are total passes, never an unlimited
// replay sentinel. The uint32 bound matches the finite source owner contract.
func ResolveOfflinePassCount(v *viper.Viper, flags *pflag.FlagSet, setting Uint64Setting, files bool) (*uint32, error) {
	count, _, err := ResolveOfflinePassCountWithSource(v, flags, setting, files)
	return count, err
}

// ResolveOfflinePassCountWithSource also returns the selected configuration layer.
func ResolveOfflinePassCountWithSource(v *viper.Viper, flags *pflag.FlagSet, setting Uint64Setting, files bool) (*uint32, SettingSource, error) {
	value, source, err := setting.ResolveWithSource(v, flags)
	if err != nil {
		return nil, source, err
	}
	explicit := sourceSettingExplicit(v, flags, SourceSetting{Key: setting.Key, Flag: setting.Flag, Environment: setting.Environment, EnvironmentPrefix: setting.EnvironmentPrefix})
	if !explicit {
		return nil, source, nil
	}
	if value == 0 || value > math.MaxUint32 {
		return nil, source, fmt.Errorf("%s must be a positive finite decimal count within the uint32 range", setting.Key)
	}
	if !files {
		return nil, source, fmt.Errorf("%s requires offline files", setting.Key)
	}
	count := uint32(value)
	return &count, source, nil
}
