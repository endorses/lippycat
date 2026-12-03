//go:build hunter || all

package hunt

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var hunterOfflineReaderSettings = hunterconfig.OfflineReaderSettings

var hunterOfflinePaceSetting = hunterconfig.OfflinePaceSetting

var hunterOfflinePassesSetting = hunterconfig.OfflinePassesSetting

var hunterOfflineFilesSetting = cmdutil.StringListSetting{Key: "hunter.offline.files", Flag: "read-file", Environment: "LIPPYCAT_HUNTER_OFFLINE_FILES", EnvironmentPrefix: "LIPPYCAT"}

func hunterOfflineSourceSettings() cmdutil.OfflineSourceSettings {
	return cmdutil.OfflineSourceSettings{
		Files: hunterOfflineFilesSetting, MaxFiles: int(capture.DefaultOfflineMaxFiles),
		Options: []cmdutil.SourceSetting{
			{Key: hunterOfflinePaceSetting.Key, Flag: hunterOfflinePaceSetting.Flag, Environment: hunterOfflinePaceSetting.Environment, EnvironmentPrefix: hunterOfflinePaceSetting.EnvironmentPrefix},
			{Key: hunterOfflinePassesSetting.Key, Flag: hunterOfflinePassesSetting.Flag, Environment: hunterOfflinePassesSetting.Environment, EnvironmentPrefix: hunterOfflinePassesSetting.EnvironmentPrefix},
		},
		Live: []cmdutil.SourceSetting{
			{Key: hunterInterfacesSetting.Key, Flag: hunterInterfacesSetting.Flag, Environment: hunterInterfacesSetting.Environment, EnvironmentPrefix: hunterInterfacesSetting.EnvironmentPrefix},
			{Key: snaplenSetting.Key, Flag: snaplenSetting.Flag, Environment: snaplenSetting.Environment, EnvironmentPrefix: snaplenSetting.EnvironmentPrefix},
			{Key: promiscSetting.Key, Flag: promiscSetting.Flag, Environment: promiscSetting.Environment, EnvironmentPrefix: promiscSetting.EnvironmentPrefix},
			{Key: pcapBufferSetting.Key, Flag: pcapBufferSetting.Flag, Environment: pcapBufferSetting.Environment, EnvironmentPrefix: pcapBufferSetting.EnvironmentPrefix},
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
