package hunterconfig

import (
	"fmt"
	"math"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	ShutdownDrainTimeoutSetting = cmdutil.CountSetting{Key: "hunter.shutdown_drain_timeout_ms", Flag: "shutdown-drain-timeout-ms", Environment: "LIPPYCAT_HUNTER_SHUTDOWN_DRAIN_TIMEOUT_MS", EnvironmentPrefix: "LIPPYCAT", Default: int(huntershutdown.DefaultDrainTimeout / time.Millisecond)}
	ShutdownTimeoutSetting      = cmdutil.CountSetting{Key: "hunter.shutdown_timeout_ms", Flag: "shutdown-timeout-ms", Environment: "LIPPYCAT_HUNTER_SHUTDOWN_TIMEOUT_MS", EnvironmentPrefix: "LIPPYCAT", Default: int(huntershutdown.DefaultTimeout / time.Millisecond)}
)

func ResolveShutdownLimits(v *viper.Viper, flags *pflag.FlagSet) (huntershutdown.Limits, error) {
	limits, _, err := ResolveShutdownLimitsWithSource(v, flags)
	return limits, err
}

// ResolveShutdownLimitsWithSource preserves native selected-file types and the
// strict explicit CLI > exact environment > configuration > default precedence.
func ResolveShutdownLimitsWithSource(v *viper.Viper, flags *pflag.FlagSet) (huntershutdown.Limits, map[string]cmdutil.SettingSource, error) {
	var limits huntershutdown.Limits
	sources := make(map[string]cmdutil.SettingSource)
	for _, field := range []struct {
		setting cmdutil.CountSetting
		target  *time.Duration
	}{{ShutdownDrainTimeoutSetting, &limits.DrainTimeout}, {ShutdownTimeoutSetting, &limits.Timeout}} {
		s := field.setting
		value, source, err := (cmdutil.Uint64Setting{Key: s.Key, Flag: s.Flag, Environment: s.Environment, EnvironmentPrefix: s.EnvironmentPrefix, Default: uint64(s.Default)}).ResolveWithSource(v, flags)
		if err != nil || value == 0 || value > uint64(math.MaxInt) || value > uint64(math.MaxInt64/int64(time.Millisecond)) {
			return huntershutdown.Limits{}, sources, fmt.Errorf("%s must be positive integer milliseconds within the platform int and duration range", s.Key)
		}
		*field.target = time.Duration(value) * time.Millisecond
		sources[s.Key] = source
	}
	resolved, err := limits.Normalize()
	return resolved, sources, err
}
