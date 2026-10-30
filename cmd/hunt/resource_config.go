//go:build hunter || all

package hunt

import (
	"fmt"
	"math"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	snaplenSetting      = cmdutil.CountSetting{Key: "hunter.capture.snaplen", Flag: "snaplen", Environment: "LIPPYCAT_HUNTER_CAPTURE_SNAPLEN", Default: pcaptypes.DefaultPcapSnapshotLen}
	bufferSetting       = cmdutil.CountSetting{Key: "hunter.buffer_size", Flag: "buffer-size", Environment: "LIPPYCAT_HUNTER_BUFFER_SIZE", Default: 10000}
	sipSetting          = cmdutil.CountSetting{Key: "hunter.sip_buffer_size", Flag: "sip-buffer-size", Environment: "LIPPYCAT_HUNTER_SIP_BUFFER_SIZE"}
	batchSetting        = cmdutil.CountSetting{Key: "hunter.batch_size", Flag: "batch-size", Environment: "LIPPYCAT_HUNTER_BATCH_SIZE", Default: 64}
	batchTimeoutSetting = cmdutil.CountSetting{Key: "hunter.batch_timeout_ms", Flag: "batch-timeout", Environment: "LIPPYCAT_HUNTER_BATCH_TIMEOUT_MS", Default: 100}
	batchQueueSetting   = cmdutil.CountSetting{Key: "hunter.batch_queue_size", Flag: "batch-queue-size", Environment: "LIPPYCAT_HUNTER_BATCH_QUEUE_SIZE", Default: 1000}
	slowIntervalSetting = cmdutil.CountSetting{Key: "hunter.slow_interval_ms", Flag: "slow-interval-ms", Environment: "LIPPYCAT_HUNTER_SLOW_INTERVAL_MS", Default: 100}
	pcapBufferSetting   = cmdutil.CountSetting{Key: "pcap_buffer_size", Flag: "pcap-buffer-size", Environment: "LIPPYCAT_PCAP_BUFFER_SIZE", Default: pcaptypes.DefaultPcapBufferSize, Signed: true}
	diskBufferSetting   = cmdutil.CountSetting{Key: "hunter.disk_buffer.max_mb", Flag: "disk-buffer-max-mb", Environment: "LIPPYCAT_HUNTER_DISK_BUFFER_MAX_MB", Default: 1024}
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
	for _, setting := range []cmdutil.CountSetting{snaplenSetting, bufferSetting, sipSetting, batchSetting, batchTimeoutSetting, batchQueueSetting, slowIntervalSetting, pcapBufferSetting, diskBufferSetting} {
		if flags != nil && flags.Lookup(setting.Flag) != nil {
			if err := v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)); err != nil {
				return fmt.Errorf("bind resource flag %s: %w", setting.Flag, err)
			}
		}
		if err := v.BindEnv(setting.Key, setting.Environment); err != nil {
			return fmt.Errorf("bind resource environment %s: %w", setting.Environment, err)
		}
	}
	return nil
}

func resolveHunterResourcesFrom(v *viper.Viper, flags *pflag.FlagSet, config hunter.Config) (hunter.Config, error) {
	for _, field := range []struct {
		setting  cmdutil.CountSetting
		target   *int
		positive bool
	}{
		{bufferSetting, &config.BufferSize, true},
		{sipSetting, &config.SIPBufferSize, false},
		{batchSetting, &config.BatchSize, true},
		{batchQueueSetting, &config.BatchQueueSize, false},
	} {
		value, err := field.setting.Resolve(v, flags)
		if err != nil {
			return hunter.Config{}, err
		}
		if field.positive && value == 0 {
			return hunter.Config{}, fmt.Errorf("%s must be positive", field.setting.Key)
		}
		*field.target = value
	}
	for _, field := range []struct {
		setting cmdutil.CountSetting
		target  *time.Duration
	}{
		{batchTimeoutSetting, &config.BatchTimeout},
		{slowIntervalSetting, &config.SlowInterval},
	} {
		value, err := field.setting.Resolve(v, flags)
		if err != nil {
			return hunter.Config{}, err
		}
		if value == 0 || int64(value) > math.MaxInt64/int64(time.Millisecond) {
			return hunter.Config{}, fmt.Errorf("%s must be positive milliseconds representable as a duration", field.setting.Key)
		}
		*field.target = time.Duration(value) * time.Millisecond
	}
	snaplen, err := snaplenSetting.Resolve(v, flags)
	if err != nil {
		return hunter.Config{}, err
	}
	if err := pcaptypes.ValidateSnaplen(snaplen); err != nil {
		return hunter.Config{}, fmt.Errorf("%s: %w", snaplenSetting.Key, err)
	}
	config.Snaplen = snaplen
	kernelBytes, err := pcapBufferSetting.Resolve(v, flags)
	if err != nil {
		return hunter.Config{}, err
	}
	// libpcap pcap_set_buffer_size accepts C int. Nonpositive values retain the
	// existing live-capture sentinel selecting the default 16 MiB buffer.
	if kernelBytes > math.MaxInt32 {
		return hunter.Config{}, fmt.Errorf("pcap_buffer_size exceeds the libpcap signed 32-bit byte range")
	}
	diskMB, err := diskBufferSetting.Resolve(v, flags)
	if err != nil {
		return hunter.Config{}, err
	}
	if uint64(diskMB) > math.MaxUint64/(1024*1024) {
		return hunter.Config{}, fmt.Errorf("hunter.disk_buffer.max_mb overflows byte capacity")
	}
	if config.DiskBufferEnabled {
		config.DiskBufferMaxSize = uint64(diskMB) * 1024 * 1024
	}
	return hunter.NormalizeResourceConfig(config)
}
