//go:build hunter || all

package hunt

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestCheckedHunterPreservesReassemblyPolicy(t *testing.T) {
	const env = "LIPPYCAT_EVENTS_REASSEMBLY_MAX_RETAINED_BYTES"
	for _, test := range []struct {
		name        string
		yaml, env   string
		forwardMode string
		want        uint64
	}{
		{name: "default", want: eventconfig.DefaultReassemblyRetainedBytes},
		{name: "selected YAML", yaml: "8388608", want: 8 << 20},
		{name: "event mode", yaml: "8388608", forwardMode: "events", want: 8 << 20},
		{name: "environment precedence", yaml: "false", env: "16777216", want: 16 << 20},
		{name: "explicit zero", yaml: "0"},
		{name: "explicit environment zero", yaml: "8388608", env: "0"},
		{name: "invalid syntax", env: "SECRET-invalid"},
		{name: "overflow", env: "18446744073709551616"},
	} {
		t.Run(test.name, func(t *testing.T) {
			previous := *viper.GetViper()
			v := viper.New()
			*viper.GetViper() = *v
			t.Cleanup(func() { *viper.GetViper() = previous })
			t.Setenv(env, test.env)
			if test.env == "" {
				require.NoError(t, os.Unsetenv(env))
			}
			if test.yaml != "" {
				viper.SetConfigType("yaml")
				require.NoError(t, viper.ReadConfig(strings.NewReader("events:\n  reassembly:\n    max_retained_bytes: "+test.yaml+"\n")))
			}
			if test.forwardMode != "" {
				viper.Set("hunter.forward_mode", test.forwardMode)
			}
			if test.want == 0 {
				viper.Set("hunter.debug_listen", "0.0.0.0:0")
				err := HuntCmd.PersistentPreRunE(HuntCmd, nil)
				require.ErrorContains(t, err, eventconfig.ReassemblyMaxRetainedBytesKey)
				require.NotContains(t, err.Error(), "SECRET")
				return
			}
			config, err := buildHunterConfigChecked(genericHunterConfigSpec(""))
			require.NoError(t, err)
			require.Equal(t, test.want, config.EventAnalysis.EffectiveReassembly().MaxRetainedBytes)
		})
	}
}

func TestEventPolicyHunterConfigSnapshot(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.Set("events.inventory.enabled", true)
	viper.Set("events.inventory.local_cidrs", []string{"192.0.2.0/24"})
	viper.Set("events.ntp.timeout", 3*time.Second)
	config := buildHunterConfig(protocolHunterConfigSpec("generic", ""))
	require.NoError(t, config.EventAnalysis.Validate())
	viper.Set("events.ntp.timeout", 6*time.Second)
	viper.Set("events.inventory.local_cidrs", []string{"198.51.100.0/24"})
	require.Equal(t, 3*time.Second, config.EventAnalysis.NTP.Timeout)
	require.Equal(t, []string{"192.0.2.0/24"}, config.EventAnalysis.Inventory.LocalCIDRs)
}

func TestEventPolicyHunterDefaultAndExplicitOptOut(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	config := buildHunterConfig(protocolHunterConfigSpec("generic", ""))
	require.NoError(t, config.EventAnalysis.Validate())
	require.True(t, config.EventAnalysis.Inventory.Enabled)
	require.Empty(t, config.EventAnalysis.Inventory.LocalCIDRs)
	viper.Set("events.inventory.enabled", false)
	config = buildHunterConfig(protocolHunterConfigSpec("generic", ""))
	require.NoError(t, config.EventAnalysis.Validate())
	require.False(t, config.EventAnalysis.Inventory.Enabled)
}
