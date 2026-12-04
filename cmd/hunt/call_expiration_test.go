//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/endorses/lippycat/internal/testutil/durationfixture"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterCallExpirationFromSelectedConfig(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	profile := voip.GetConfig()
	t.Cleanup(func() { voip.SetConfig(profile) })
	installed := *profile
	installed.CallExpirationTime = 27 * time.Minute
	voip.SetConfig(&installed)
	t.Setenv("LIPPYCAT_PRODUCTION", "false")
	for _, tc := range []struct {
		name, yaml, env string
		want            time.Duration
		source          cmdutil.SettingSource
		invalid         bool
	}{
		{name: "profile fallback", want: installed.CallExpirationTime, source: cmdutil.SourceDefault},
		{name: "root", yaml: "voip: {call_expiration_time: 2s}", want: 2 * time.Second, source: cmdutil.SourceViper},
		{name: "role alias", yaml: "hunter: {voip: {call_expiration_time: 3s}}", want: 3 * time.Second, source: cmdutil.SourceViper},
		{name: "environment overrides invalid file", yaml: "voip: {call_expiration_time: null}", env: "4s", want: 4 * time.Second, source: cmdutil.SourceEnvironment},
		{name: "root zero", yaml: "voip: {call_expiration_time: 0}", invalid: true},
		{name: "role alias zero", yaml: "hunter: {voip: {call_expiration_time: 0s}}", invalid: true},
		{name: "environment zero overrides file", yaml: "voip: {call_expiration_time: 5s}", env: "0", invalid: true},
		{name: "bare count", yaml: "voip: {call_expiration_time: 123}", invalid: true},
		{name: "null", yaml: "hunter: {voip: {call_expiration_time: null}}", invalid: true},
		{name: "invalid environment", env: "PRIVATE-value", invalid: true},
		{name: "negative", env: "-1s", invalid: true},
		{name: "overflow", env: durationfixture.Overflow(), invalid: true},
		{name: "rounds to zero", env: "0.01ns", invalid: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*viper.GetViper() = *viper.New()
			t.Setenv(hunterconfig.CallExpirationEnvironment, tc.env)
			if tc.env == "" {
				require.NoError(t, os.Unsetenv(hunterconfig.CallExpirationEnvironment))
			}
			path := filepath.Join(t.TempDir(), "hunter.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.yaml+"\n"), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
			viper.Set("hunter.debug_listen", "0.0.0.0:0")
			config, err := huntSIPStreamConfig(voipHuntCmd)
			if tc.invalid {
				require.ErrorContains(t, err, hunterconfig.CallExpirationKey)
				require.NotContains(t, err.Error(), "PRIVATE-value")
				require.ErrorContains(t, HuntCmd.PersistentPreRunE(voipHuntCmd, nil), hunterconfig.CallExpirationKey)
				_, err := hunterconfig.ResolveVoIP(viper.GetViper(), voipHuntCmd.Flags())
				require.ErrorContains(t, err, hunterconfig.CallExpirationKey)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, config.CallExpirationTime)
			require.Equal(t, installed.CallExpirationTime, voip.GetConfig().CallExpirationTime)
			resources, err := hunterconfig.ResolveVoIP(viper.GetViper(), voipHuntCmd.Flags())
			require.NoError(t, err)
			for _, input := range []string{"live", "offline"} {
				report, err := resources.Report(input)
				require.NoError(t, err)
				require.Contains(t, report.Resources, hunterconfig.Resource{
					Key: hunterconfig.CallExpirationKey, Requested: config.CallExpirationTime.String(), RequestedUnit: "Go_duration",
					Effective: int64(config.CallExpirationTime), Unit: "nanoseconds", Scope: "hunter_voip_inactive_calls",
					Status: "active", Source: tc.source,
				})
			}
		})
	}
}
