//go:build hunter || all

package hunt

import (
	"fmt"
	"os"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var hunterPatternAlgorithmSetting = cmdutil.StringSetting{Key: "voip.pattern_algorithm", Flag: "pattern-algorithm", Environment: "LIPPYCAT_VOIP_PATTERN_ALGORITHM", Default: "auto"}
var hunterPatternBufferSetting = cmdutil.CountSetting{Key: "voip.pattern_buffer_mb", Flag: "pattern-buffer-mb", Environment: "LIPPYCAT_VOIP_PATTERN_BUFFER_MB", Default: 64}

func bindHunterPatternConfig(v *viper.Viper, flags *pflag.FlagSet) error {
	for _, setting := range []struct{ key, flag, environment string }{
		{hunterPatternAlgorithmSetting.Key, hunterPatternAlgorithmSetting.Flag, hunterPatternAlgorithmSetting.Environment},
		{hunterPatternBufferSetting.Key, hunterPatternBufferSetting.Flag, hunterPatternBufferSetting.Environment},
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

func resolveHunterPatternConfig(v *viper.Viper, flags *pflag.FlagSet) (gpuaccel.PatternAlgorithm, error) {
	value, err := hunterPatternAlgorithmSetting.Resolve(v, flags)
	if err != nil {
		return "", err
	}
	algorithm := gpuaccel.PatternAlgorithm(value)
	switch algorithm {
	case gpuaccel.PatternAlgorithmAuto, gpuaccel.PatternAlgorithmLinear, gpuaccel.PatternAlgorithmAhoCorasick:
	default:
		return "", fmt.Errorf("%s must be auto, linear or aho-corasick", hunterPatternAlgorithmSetting.Key)
	}
	// The legacy 64 MB default was only a placeholder; no matcher consumes it.
	// Do not present an explicitly requested budget as enforced.
	_, environment := os.LookupEnv(hunterPatternBufferSetting.Environment)
	changed := flags != nil && flags.Lookup(hunterPatternBufferSetting.Flag) != nil && flags.Changed(hunterPatternBufferSetting.Flag)
	if environment || changed || v.IsSet(hunterPatternBufferSetting.Key) || cmdutil.SelectedConfigExplicitlyNull(v, hunterPatternBufferSetting.Key) {
		return "", fmt.Errorf("%s (--%s) is unsupported: hunter pattern-memory budget enforcement is not implemented", hunterPatternBufferSetting.Key, hunterPatternBufferSetting.Flag)
	}
	return algorithm, nil
}
