//go:build hunter || all

package hunt

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterCommonResourceEnvironmentAtStartupAndInReport(t *testing.T) {
	for _, tc := range []struct {
		key, value             string
		defaultValue, selected any
		runtimeValue           func(hunter.Config) any
	}{
		{"hunter.shutdown_drain_timeout_ms", "37", int64(5000), int64(37), func(c hunter.Config) any { return c.ShutdownDrainTimeout.Milliseconds() }},
		{"hunter.shutdown_timeout_ms", "5050", int64(10000), int64(5050), func(c hunter.Config) any { return c.ShutdownTimeout.Milliseconds() }},
		{"hunter.disk_buffer.enabled", "true", false, true, func(c hunter.Config) any { return c.DiskBufferEnabled }},
		{"hunter.capture_payload_bytes", "2222222", uint64(64 << 20), uint64(2222222), func(c hunter.Config) any { return c.CapturePayloadBytes }},
		{"hunter.forwarding_payload_bytes", "3333333", uint64(64 << 20), uint64(3333333), func(c hunter.Config) any { return c.ForwardingPayloadBytes }},
		{"hunter.events.spool.max_bytes", "0", uint64(1 << 30), uint64(0), func(c hunter.Config) any { return c.EventSpoolMaxBytes }},
		{"hunter.sip_priority.promotion_max_flows", "17", 4096, 17, func(c hunter.Config) any { return c.SIPPriority.PromotionMaxFlows }},
		{"hunter.sip_priority.port_hints", "true", false, true, func(c hunter.Config) any { return c.SIPPriority.PortHints }},
		{"hunter.sip_priority.partial_prefix_hints", "false", false, false, func(c hunter.Config) any { return c.SIPPriority.PartialPrefixHints }},
	} {
		t.Run(tc.key, func(t *testing.T) {
			installCommonConfigFixture(t)
			v := viper.GetViper()
			v.AutomaticEnv()
			t.Setenv("LIPPYCAT_HUNTER_FORWARD_MODE", "events")
			t.Setenv("LIPPYCAT_HUNTER_EVENTS_DELIVERY_PROFILE", "memory_only")
			rawKey := strings.ToUpper(tc.key)
			env := "LIPPYCAT_" + strings.ReplaceAll(rawKey, ".", "_")
			t.Setenv(env, "")
			require.NoError(t, os.Unsetenv(env))
			t.Setenv(rawKey, "PRIVATE-invalid")
			t.Setenv("LIPPYCAT_"+rawKey, "PRIVATE-invalid")

			verify := func(want any, source cmdutil.SettingSource) {
				t.Helper()
				runtime, err := buildHunterConfigChecked(genericHunterConfigSpec(""))
				require.NoError(t, err)
				require.Equal(t, want, tc.runtimeValue(runtime))
				resources, err := hunterconfig.Resolve(v, nil)
				require.NoError(t, err)
				report, err := resources.Report("live")
				require.NoError(t, err)
				for _, row := range report.Resources {
					if row.Key == tc.key {
						require.Equal(t, want, row.Requested)
						require.Equal(t, want, row.Effective)
						require.Equal(t, source, row.Source)
						return
					}
				}
				t.Fatalf("effective report omitted %s", tc.key)
			}
			verify(tc.defaultValue, cmdutil.SourceDefault)
			loadEventSpoolAgeYAML(t, v, hunterSettingYAML(tc.key, "null"))
			t.Setenv(env, tc.value)
			verify(tc.selected, cmdutil.SourceEnvironment)
			t.Setenv(env, "PRIVATE-invalid")
			_, err := buildHunterConfigChecked(genericHunterConfigSpec(""))
			require.ErrorContains(t, err, tc.key)
			require.NotContains(t, err.Error(), "PRIVATE")
			_, err = hunterconfig.Resolve(v, nil)
			require.ErrorContains(t, err, tc.key)
			require.NotContains(t, err.Error(), "PRIVATE")
		})
	}
}
