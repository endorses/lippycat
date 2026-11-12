//go:build tap || all

package tap

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/captureconfig"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var tapOfflineReaderSettings = captureconfig.OfflineReaderSettings{Prefix: "tap.offline", EnvironmentPrefix: "LIPPYCAT_TAP_OFFLINE"}

func resolveTapOfflineSource() ([]string, *capture.OfflineReaderLimits, error) {
	return tapOfflineReaderSettings.ResolveFiles(viper.GetViper(), filterStoreFlags, tapOfflineSettings)
}

var tapOfflinePaceSetting = cmdutil.BoolSetting{Key: "tap.offline.pace", Flag: "replay-pace", Environment: "LIPPYCAT_TAP_OFFLINE_PACE"}

var tapOfflinePassesSetting = cmdutil.Uint64Setting{Key: "tap.offline.repeat_count", Flag: "replay-count", Environment: "LIPPYCAT_TAP_OFFLINE_REPEAT_COUNT", Default: 1}

func resolveTapOfflinePasses(files []string) (*uint32, error) {
	return cmdutil.ResolveOfflinePassCount(viper.GetViper(), filterStoreFlags, tapOfflinePassesSetting, len(files) > 0)
}

var tapOfflineSettings = cmdutil.OfflineSourceSettings{
	Files:    cmdutil.StringListSetting{Key: "tap.offline.files", Flag: "read-file", Environment: "LIPPYCAT_TAP_OFFLINE_FILES"},
	MaxFiles: int(capture.DefaultOfflineMaxFiles),
	Options: []cmdutil.SourceSetting{
		{Key: tapOfflinePaceSetting.Key, Flag: tapOfflinePaceSetting.Flag, Environment: tapOfflinePaceSetting.Environment},
		{Key: tapOfflinePassesSetting.Key, Flag: tapOfflinePassesSetting.Flag, Environment: tapOfflinePassesSetting.Environment},
	},
	Live: []cmdutil.SourceSetting{
		{Key: "tap.interfaces", Flag: "interface", Environment: "LIPPYCAT_TAP_INTERFACES"},
		{Key: "tap.capture.snaplen", Flag: "snaplen", Environment: "LIPPYCAT_TAP_CAPTURE_SNAPLEN"},
		{Key: "tap.promiscuous", Flag: "promisc", Environment: "LIPPYCAT_TAP_PROMISCUOUS"},
		{Key: "promiscuous", Environment: "LIPPYCAT_PROMISCUOUS"},
		{Key: "tap.pcap_buffer_size", Flag: "pcap-buffer-size", Environment: "LIPPYCAT_TAP_PCAP_BUFFER_SIZE"},
		{Key: "pcap_buffer_size", Environment: "LIPPYCAT_PCAP_BUFFER_SIZE"},
	},
}

// Validate before debugging, protocol setup, or a kernel admission session can
// create resources. The runtime repeats this check for direct builder callers.
func validateTapOfflineCommand(cmd *cobra.Command) error {
	files, _, err := resolveTapOfflineSource()
	if err != nil {
		return err
	}
	passes, err := resolveTapOfflinePasses(files)
	if err != nil {
		return err
	}
	if liConfig := GetLIConfig(); liConfig != nil {
		if err := validateTapOfflineLIPasses(liConfig.Enabled, passes); err != nil {
			return err
		}
	}
	pace, err := tapOfflinePaceSetting.Resolve(viper.GetViper(), filterStoreFlags)
	if err != nil {
		return err
	}
	if pace && len(files) == 0 {
		return fmt.Errorf("tap.offline.pace requires offline files")
	}
	if len(files) == 0 {
		return err
	}
	config := processor.Config{}
	if err := applyTapUpstreamConfig(cmd, &config); err != nil {
		return err
	}
	if len(config.UpstreamProcessors) != 0 || config.UpstreamAddr != "" {
		return fmt.Errorf("tap.offline.files cannot forward to an upstream processor: replay provenance is not supported by that transport")
	}
	admission, err := (cmdutil.BoolSetting{Key: "tap.voip.rtp_ebpf.enabled", Flag: "rtp-ebpf", Environment: "LIPPYCAT_TAP_VOIP_RTP_EBPF_ENABLED"}).Resolve(viper.GetViper(), cmd.Flags())
	if err != nil {
		return err
	}
	if admission {
		return fmt.Errorf("tap.offline.files cannot use live RTP eBPF admission")
	}
	return nil
}

func validateTapOfflineLIPasses(enabled bool, passes *uint32) error {
	if enabled && passes != nil && *passes > 1 {
		return fmt.Errorf("tap offline replay with LI enabled does not support more than one pass")
	}
	return nil
}

func validateTapOfflineRuntime(config processor.Config, sourceConfig source.LocalSourceConfig) error {
	if err := validateTapOfflineLIPasses(config.LIEnabled, sourceConfig.OfflinePasses); err != nil {
		return err
	}
	if sourceConfig.OfflinePace && len(sourceConfig.OfflineFiles) == 0 {
		return fmt.Errorf("timestamp pacing requires offline files")
	}
	if len(sourceConfig.OfflineFiles) == 0 {
		return nil
	}
	if len(config.UpstreamProcessors) != 0 || config.UpstreamAddr != "" {
		return fmt.Errorf("tap.offline.files cannot forward to an upstream processor: replay provenance is not supported by that transport")
	}
	if len(sourceConfig.Interfaces) != 0 || sourceConfig.Snaplen != 0 || sourceConfig.CaptureInterfaces != nil || sourceConfig.FilterInstaller != nil || sourceConfig.AdmissionStatus != nil {
		return fmt.Errorf("tap.offline.files cannot be combined with live capture settings or RTP eBPF admission")
	}
	return nil
}
