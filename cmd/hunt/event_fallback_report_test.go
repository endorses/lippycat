//go:build hunter || all

package hunt

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterPacketFallbackFlagMatchesResourceReport(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper(), eventPolicyFlags = previous, previousFlags })
	v, flags := hunterBooleanFixture(t)
	*viper.GetViper(), eventPolicyFlags = *v, flags
	v = viper.GetViper()
	v.AutomaticEnv()
	v.Set("hunter.processor_addr", "receiver:55555")
	v.Set("hunter.forward_mode", "events")
	v.Set("hunter.events.delivery_profile", "memory-only")
	t.Setenv(eventFallbackSetting.Environment, "PRIVATE-invalid")
	require.NoError(t, flags.Set(eventFallbackSetting.Flag, "false"))
	config, err := buildHunterConfigChecked(genericHunterConfigSpec(""))
	require.NoError(t, err)
	require.False(t, config.EventFallbackToPackets)
	r, err := hunterconfig.Resolve(v, flags)
	require.NoError(t, err)
	report, err := r.Report("live")
	require.NoError(t, err)
	var found bool
	for _, row := range report.Resources {
		if row.Key == eventFallbackSetting.Key {
			found = true
			require.Equal(t, config.EventFallbackToPackets, row.Requested)
			require.Equal(t, config.EventFallbackToPackets, row.Effective)
			require.Equal(t, "flag", string(row.Source))
		}
	}
	require.True(t, found)

	require.NoError(t, flags.Set(eventFallbackSetting.Flag, "true"))
	config, err = buildHunterConfigChecked(genericHunterConfigSpec(""))
	require.NoError(t, err)
	require.True(t, config.EventFallbackToPackets)
	v.Set("hunter.forward_mode", "packets")
	_, err = buildHunterConfigChecked(genericHunterConfigSpec(""))
	require.ErrorContains(t, err, "only valid with --forward-mode=events")
	r, err = hunterconfig.Resolve(v, flags)
	require.NoError(t, err)
	_, err = r.Report("live")
	require.ErrorContains(t, err, "only valid with --forward-mode=events")
}
