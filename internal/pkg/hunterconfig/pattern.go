package hunterconfig

import (
	"fmt"
	"os"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/gpuaccel"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var PatternAlgorithmSetting = cmdutil.StringSetting{Key: "voip.pattern_algorithm", Flag: "pattern-algorithm", Environment: "LIPPYCAT_VOIP_PATTERN_ALGORITHM", EnvironmentPrefix: "LIPPYCAT", Default: string(gpuaccel.PatternAlgorithmAuto)}
var PatternBufferSetting = cmdutil.CountSetting{Key: "voip.pattern_buffer_mb", Flag: "pattern-buffer-mb", Environment: "LIPPYCAT_VOIP_PATTERN_BUFFER_MB", Default: 64}

func resolvePatternAlgorithm(v *viper.Viper, flags *pflag.FlagSet) (gpuaccel.PatternAlgorithm, cmdutil.SettingSource, error) {
	value, source, err := PatternAlgorithmSetting.ResolveWithSource(v, flags)
	if err != nil {
		return "", source, err
	}
	algorithm := gpuaccel.PatternAlgorithm(value)
	switch algorithm {
	case gpuaccel.PatternAlgorithmAuto, gpuaccel.PatternAlgorithmLinear, gpuaccel.PatternAlgorithmAhoCorasick:
		return algorithm, source, nil
	default:
		return "", source, fmt.Errorf("%s must be auto, linear or aho-corasick", PatternAlgorithmSetting.Key)
	}
}

// resolvePatternBufferRequest retains only a valid count and its source. The
// setting is a legacy placeholder, so the diagnostic must redact other input.
func resolvePatternBufferRequest(v *viper.Viper, flags *pflag.FlagSet) (*int, cmdutil.SettingSource) {
	setting := PatternBufferSetting
	var raw any
	var source cmdutil.SettingSource
	if flags != nil && flags.Changed(setting.Flag) {
		raw, source = flags.Lookup(setting.Flag).Value.String(), cmdutil.SourceFlag
	} else if value, present := os.LookupEnv(setting.Environment); present {
		raw, source = value, cmdutil.SourceEnvironment
	} else if cmdutil.SelectedConfigExplicitlyNull(v, setting.Key) {
		return nil, cmdutil.SourceConfiguration
	} else if v.IsSet(setting.Key) {
		raw, source = v.Get(setting.Key), cmdutil.SourceViper
	} else {
		return &setting.Default, cmdutil.SourceDefault
	}
	requested, err := setting.Parse(raw)
	if err != nil {
		return nil, source
	}
	return &requested, source
}

// ResolvePatternConfig is the startup path shared by hunter commands.
func ResolvePatternConfig(v *viper.Viper, flags *pflag.FlagSet) (gpuaccel.PatternAlgorithm, error) {
	algorithm, _, err := resolvePatternAlgorithm(v, flags)
	if err != nil {
		return "", err
	}
	_, source := resolvePatternBufferRequest(v, flags)
	if source != cmdutil.SourceDefault {
		return "", fmt.Errorf("%s (--%s) is unsupported: hunter pattern-memory budget enforcement is not implemented", PatternBufferSetting.Key, PatternBufferSetting.Flag)
	}
	return algorithm, nil
}
