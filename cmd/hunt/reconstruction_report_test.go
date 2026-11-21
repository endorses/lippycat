//go:build hunter || all

package hunt

import (
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
	"testing"
)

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
