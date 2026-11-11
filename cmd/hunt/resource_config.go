//go:build hunter || all

package hunt

import (
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	snaplenSetting      = hunterconfig.SnaplenSetting
	bufferSetting       = hunterconfig.BufferSetting
	sipSetting          = hunterconfig.SIPSetting
	batchSetting        = hunterconfig.BatchSetting
	batchTimeoutSetting = hunterconfig.BatchTimeoutSetting
	batchQueueSetting   = hunterconfig.BatchQueueSetting
	slowIntervalSetting = hunterconfig.SlowIntervalSetting
	pcapBufferSetting   = hunterconfig.PCAPBufferSetting
	diskBufferSetting   = hunterconfig.DiskBufferSetting
)

func resolveHunterResources(config hunter.Config) (hunter.Config, error) {
	if err := bindHunterResourceSettings(viper.GetViper(), eventPolicyFlags); err != nil {
		return hunter.Config{}, err
	}
	return resolveHunterResourcesFrom(viper.GetViper(), eventPolicyFlags, config)
}

// Binding and strict resolution share the same settings so live capture's
// existing Viper reader observes the value validated by the command.
func bindHunterResourceSettings(v *viper.Viper, flags *pflag.FlagSet) error {
	return hunterconfig.Bind(v, flags)
}
func resolveHunterResourcesFrom(v *viper.Viper, flags *pflag.FlagSet, config hunter.Config) (hunter.Config, error) {
	r, err := hunterconfig.ResolveCounts(v, flags)
	if err != nil {
		return hunter.Config{}, err
	}
	config.BufferSize, config.SIPBufferSize = r.BufferSize, r.SIPBufferSize
	config.BatchSize, config.BatchQueueSize = r.BatchSize, r.BatchQueueSize
	config.BatchTimeout, config.SlowInterval = r.BatchTimeout, r.SlowInterval
	config.Snaplen = r.Snaplen
	if config.DiskBufferEnabled {
		config.DiskBufferMaxSize = uint64(r.DiskMaxMB) * 1024 * 1024
	}
	return hunter.NormalizeResourceConfig(config)
}
