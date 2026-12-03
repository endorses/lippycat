//go:build hunter || all

package hunt

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterCapturePayloadAndSlowIntervalDefaultsAtPreflight(t *testing.T) {
	f := newHunterPreflightFixture(t, "generic")
	f.load(t)
	f.command.SetArgs([]string{})
	require.NoError(t, f.command.Execute())
	require.Equal(t, 100*time.Millisecond, f.effective.SlowInterval)
	require.EqualValues(t, 64<<20, f.effective.CapturePayloadBytes)
	f.assertNoStores(t)
}

func TestHunterSIPPriorityEffectiveReportMatchesActualCommonCandidate(t *testing.T) {
	v, flags := hunterSIPPriorityFixture(t)
	loadEventSpoolAgeYAML(t, v, `hunter:
  sip_priority:
    promotion_max_flows: 37
    promotion_idle_timeout: 17s
    port_hints: true
    partial_prefix_hints: true
    cleartext_ports: ["5070", "5070", "5071"]
`)
	t.Setenv(sipPromotionFlowsSetting.Environment, "39")
	t.Setenv(sipPromotionIdleSetting.Environment, "19s")
	for _, setting := range []struct{ flag, value string }{
		{sipPromotionFlowsSetting.Flag, "41"}, {sipPromotionIdleSetting.Flag, "1ns"},
		{sipPortHintsSetting.Flag, "false"}, {sipPartialHintsSetting.Flag, "false"},
		{sipCleartextPortsSetting.Flag, "5090,5090,5091"},
	} {
		require.NoError(t, flags.Set(setting.flag, setting.value))
	}
	common, err := resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	resources, err := hunterconfig.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, common.SIPPriority, resources.SIPPriority.Config)
	report, err := resources.Report("live")
	require.NoError(t, err)
	for _, row := range report.Resources {
		if _, ok := resources.SIPPriority.Sources[row.Key]; ok {
			require.EqualValues(t, "flag", row.Source)
		}
	}
	require.Equal(t, []uint16{5090, 5091}, resources.SIPPriority.Config.CleartextPorts)
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	*viper.GetViper() = *v
	eventPolicyFlags = flags
	checked, err := buildHunterConfigChecked(genericHunterConfigSpec("udp"), common)
	require.NoError(t, err)
	require.Equal(t, resources.SIPPriority.Config, checked.SIPPriority, "actual checked runtime projection matches the report resolver")
	resources.SIPPriority.Config.CleartextPorts[0] = 1
	require.Equal(t, []uint16{5090, 5091}, checked.SIPPriority.CleartextPorts, "diagnostic ownership cannot mutate the installed candidate")

}

func TestHunterReplayEffectiveReportMatchesActualFlagCandidate(t *testing.T) {
	v, flags, path := hunterFilesFixture(t)
	var count uint64
	var pace bool
	cmdutil.RegisterUint64CountFlag(flags, &count, hunterOfflinePassesSetting, "", "")
	cmdutil.RegisterBoolFlag(flags, &pace, hunterOfflinePaceSetting, "", "")
	loadEventSpoolAgeYAML(t, v, "hunter:\n  offline:\n    repeat_count: 3\n    pace: true\n")
	t.Setenv(hunterOfflinePassesSetting.Environment, "PRIVATE_INVALID_COUNT")
	t.Setenv(hunterOfflinePaceSetting.Environment, "PRIVATE_INVALID_PACE")
	require.NoError(t, flags.Parse([]string{"--read-file", path, "--replay-count=007", "--replay-pace=false"}))

	common, err := resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	var config hunter.Config
	common.apply(&config)
	require.NotNil(t, config.OfflinePasses)
	require.EqualValues(t, 7, *config.OfflinePasses)
	require.False(t, config.OfflinePace)

	resources, err := hunterconfig.Resolve(v, flags)
	require.NoError(t, err)
	report, err := resources.Report("offline")
	require.NoError(t, err)
	values := map[string]any{
		hunterOfflinePassesSetting.Key: *config.OfflinePasses,
		hunterOfflinePaceSetting.Key:   config.OfflinePace,
	}
	for _, row := range report.Resources {
		if want, ok := values[row.Key]; ok {
			require.Equal(t, want, row.Effective)
			require.Equal(t, cmdutil.SourceFlag, row.Source)
			delete(values, row.Key)
		}
	}
	require.Empty(t, values)
}

func TestHunterPromiscuousAndEmptySelectionEffectiveReportMatchesFlags(t *testing.T) {
	v, flags := hunterBooleanFixture(t)
	flags.String("no-filter-policy", "deny", "")
	t.Setenv("LIPPYCAT_HUNTER_NO_FILTER_POLICY", "invalid")
	t.Setenv("LIPPYCAT_PROMISCUOUS", "invalid")
	require.NoError(t, flags.Parse([]string{"--no-filter-policy=allow", "--promisc=false"}))
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	*viper.GetViper() = *v
	eventPolicyFlags = flags
	config, err := buildHunterConfigChecked(genericHunterConfigSpec("udp"))
	require.NoError(t, err)
	require.NotNil(t, config.Promiscuous)
	require.False(t, *config.Promiscuous)
	require.Equal(t, "allow", config.NoFilterPolicy)
	resources, err := hunterconfig.Resolve(v, flags)
	require.NoError(t, err)
	report, err := resources.Report("live")
	require.NoError(t, err)
	want := map[string]any{promiscSetting.Key: *config.Promiscuous, hunterconfig.NoFilterPolicySetting.Key: config.NoFilterPolicy}
	for _, row := range report.Resources {
		if value, ok := want[row.Key]; ok {
			require.Equal(t, value, row.Effective)
			require.Equal(t, cmdutil.SourceFlag, row.Source)
			delete(want, row.Key)
		}
	}
	require.Empty(t, want)
}
