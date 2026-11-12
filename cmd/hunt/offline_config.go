//go:build hunter || all

package hunt

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/captureconfig"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var hunterOfflineReaderSettings = captureconfig.OfflineReaderSettings{Prefix: "hunter.offline", EnvironmentPrefix: "LIPPYCAT_HUNTER_OFFLINE"}

var hunterOfflinePaceSetting = cmdutil.BoolSetting{Key: "hunter.offline.pace", Flag: "replay-pace", Environment: "LIPPYCAT_HUNTER_OFFLINE_PACE"}

var hunterOfflinePassesSetting = cmdutil.Uint64Setting{Key: "hunter.offline.repeat_count", Flag: "replay-count", Environment: "LIPPYCAT_HUNTER_OFFLINE_REPEAT_COUNT", Default: 1}

var hunterOfflineFilesSetting = cmdutil.StringListSetting{Key: "hunter.offline.files", Flag: "read-file", Environment: "LIPPYCAT_HUNTER_OFFLINE_FILES"}

func hunterOfflineSourceSettings() cmdutil.OfflineSourceSettings {
	return cmdutil.OfflineSourceSettings{
		Files: hunterOfflineFilesSetting, MaxFiles: int(capture.DefaultOfflineMaxFiles),
		Options: []cmdutil.SourceSetting{
			{Key: hunterOfflinePaceSetting.Key, Flag: hunterOfflinePaceSetting.Flag, Environment: hunterOfflinePaceSetting.Environment},
			{Key: hunterOfflinePassesSetting.Key, Flag: hunterOfflinePassesSetting.Flag, Environment: hunterOfflinePassesSetting.Environment},
		},
		Live: []cmdutil.SourceSetting{
			{Key: hunterInterfacesSetting.Key, Flag: hunterInterfacesSetting.Flag, Environment: hunterInterfacesSetting.Environment},
			{Key: snaplenSetting.Key, Flag: snaplenSetting.Flag, Environment: snaplenSetting.Environment},
			{Key: promiscSetting.Key, Flag: promiscSetting.Flag, Environment: promiscSetting.Environment},
			{Key: pcapBufferSetting.Key, Flag: pcapBufferSetting.Flag, Environment: pcapBufferSetting.Environment},
		},
	}
}

var hunterOfflineAdmissionEnabled = cmdutil.BoolSetting{Key: "hunter.voip.rtp_ebpf.enabled", Flag: "rtp-ebpf", Environment: "LIPPYCAT_HUNTER_VOIP_RTP_EBPF_ENABLED"}

func validateHunterOfflineAdmission(v *viper.Viper, flags *pflag.FlagSet) error {
	enabled, err := hunterOfflineAdmissionEnabled.Resolve(v, flags)
	if err != nil {
		return err
	}
	if enabled {
		return fmt.Errorf("hunter.offline.files does not support enabled RTP eBPF admission")
	}
	return nil
}

// Keep child-only settings in the same typed selection as inherited settings.
// The scoped set shares immutable flag definitions but never appends child
// flags to the persistent/global set used by command-independent builders.
func hunterCommandFlags(cmd *cobra.Command) *pflag.FlagSet {
	flags := pflag.NewFlagSet("hunter-executing-command", pflag.ContinueOnError)
	if eventPolicyFlags != nil {
		flags.AddFlagSet(eventPolicyFlags)
	}
	if cmd != nil {
		flags.AddFlagSet(cmd.Flags())
	}
	return flags
}
