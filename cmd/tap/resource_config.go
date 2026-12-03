//go:build tap || all

package tap

import (
	"fmt"
	"math"
	"os"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	tapBufferSetting       = cmdutil.CountSetting{Key: "tap.buffer_size", Flag: "buffer-size", Environment: "LIPPYCAT_TAP_BUFFER_SIZE", EnvironmentPrefix: "LIPPYCAT", Default: 10000}
	tapSIPSetting          = cmdutil.CountSetting{Key: "tap.sip_buffer_size", Flag: "sip-buffer-size", Environment: "LIPPYCAT_TAP_SIP_BUFFER_SIZE", EnvironmentPrefix: "LIPPYCAT"}
	tapBatchSetting        = cmdutil.CountSetting{Key: "tap.batch_size", Flag: "batch-size", Environment: "LIPPYCAT_TAP_BATCH_SIZE", EnvironmentPrefix: "LIPPYCAT", Default: 100}
	tapBatchTimeoutSetting = cmdutil.CountSetting{Key: "tap.batch_timeout_ms", Flag: "batch-timeout", Environment: "LIPPYCAT_TAP_BATCH_TIMEOUT_MS", EnvironmentPrefix: "LIPPYCAT", Default: 100}
	tapKernelBufferSetting = cmdutil.CountSetting{Key: "pcap_buffer_size", Flag: "pcap-buffer-size", Environment: "LIPPYCAT_PCAP_BUFFER_SIZE", EnvironmentPrefix: "LIPPYCAT", Default: pcaptypes.DefaultPcapBufferSize, Signed: true}
)

func bindTapResourceSettings(v *viper.Viper, flags *pflag.FlagSet) error {
	for _, setting := range []cmdutil.CountSetting{tapBufferSetting, tapSIPSetting, tapBatchSetting, tapBatchTimeoutSetting, tapKernelBufferSetting} {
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

func resolveTapResourceCount(v *viper.Viper, flags *pflag.FlagSet, setting cmdutil.CountSetting) (int, error) {
	changed := flags != nil && flags.Lookup(setting.Flag) != nil && flags.Changed(setting.Flag)
	_, environment := os.LookupEnv(setting.Environment)
	if !changed && !environment {
		if _, _, err := cmdutil.SelectedNativeSetting(v, setting.Key); err != nil {
			return 0, fmt.Errorf("%s must be a decimal integer in an object configuration", setting.Key)
		}
	}
	return setting.Resolve(v, flags)
}

func resolveTapResourcesFrom(v *viper.Viper, flags *pflag.FlagSet, config source.LocalSourceConfig) (source.LocalSourceConfig, error) {
	for _, field := range []struct {
		setting  cmdutil.CountSetting
		target   *int
		positive bool
	}{
		{tapBufferSetting, &config.BufferSize, true},
		{tapSIPSetting, &config.SIPBufferSize, false},
		{tapBatchSetting, &config.BatchSize, true},
	} {
		value, err := resolveTapResourceCount(v, flags, field.setting)
		if err != nil {
			return source.LocalSourceConfig{}, err
		}
		if field.positive && value == 0 {
			return source.LocalSourceConfig{}, fmt.Errorf("%s must be positive", field.setting.Key)
		}
		*field.target = value
	}
	milliseconds, err := resolveTapResourceCount(v, flags, tapBatchTimeoutSetting)
	if err != nil {
		return source.LocalSourceConfig{}, err
	}
	if milliseconds == 0 || int64(milliseconds) > math.MaxInt64/int64(time.Millisecond) {
		return source.LocalSourceConfig{}, fmt.Errorf("%s must be positive milliseconds representable as a duration", tapBatchTimeoutSetting.Key)
	}
	config.BatchTimeout = time.Duration(milliseconds) * time.Millisecond
	kernelBytes, err := resolveTapResourceCount(v, flags, tapKernelBufferSetting)
	if err != nil {
		return source.LocalSourceConfig{}, err
	}
	config.KernelBufferBytes = &kernelBytes
	return source.NormalizeLocalSourceConfig(config)
}
