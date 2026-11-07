//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterReadTimeoutSourcePriority(t *testing.T) {
	v := viper.New()
	defaultMS, defaultErr := resolveHunterReadTimeout(v)
	require.NoError(t, defaultErr)
	require.Equal(t, 200, defaultMS)
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("pcap_timeout_ms: 350")))
	got, err := resolveHunterReadTimeout(v)
	require.NoError(t, err)
	require.Equal(t, 350, got)
	t.Setenv(hunterLegacyReadTimeoutEnvironment, "450")
	got, err = resolveHunterReadTimeout(v)
	require.NoError(t, err)
	require.Equal(t, 450, got)
	t.Setenv(hunterReadTimeoutSetting.Environment, "0")
	got, err = resolveHunterReadTimeout(v)
	require.NoError(t, err)
	require.Zero(t, got)
	require.Equal(t, "0", v.GetString("pcap_timeout_ms"), "fresh Viper binds canonical before legacy environment")
	for _, text := range []string{"", "-1", "+1", "1ms", "1.5", "PRIVATE-invalid", "2147483648"} {
		t.Setenv(hunterReadTimeoutSetting.Environment, text)
		_, err = resolveHunterReadTimeout(v)
		require.ErrorContains(t, err, "pcap_timeout_ms")
		require.NotContains(t, err.Error(), "PRIVATE")
	}
}
func TestHunterReadTimeoutNativeErrorsBeforeResources(t *testing.T) {
	previous, previousFlags := *viper.GetViper(), eventPolicyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; eventPolicyFlags = previousFlags })
	for _, raw := range []string{"null", "true", "[]", "{}", "1.5", "-1", "2147483648", "'PRIVATE-invalid'"} {
		t.Run(raw, func(t *testing.T) {
			*viper.GetViper() = *viper.New()
			eventPolicyFlags = pflag.NewFlagSet("common", pflag.ContinueOnError)
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte("pcap_timeout_ms: "+raw), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
			root := filepath.Join(t.TempDir(), "uncreated")
			viper.Set("hunter.events.spool.dir", root)
			viper.Set("hunter.debug_listen", "0.0.0.0:0")
			for _, cmd := range []*cobra.Command{HuntCmd, dnsHuntCmd, voipHuntCmd} {
				require.ErrorContains(t, HuntCmd.PersistentPreRunE(cmd, nil), "pcap_timeout_ms")
			}
			_, err := os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
			t.Setenv(hunterLegacyReadTimeoutEnvironment, "350")
			got, err := resolveHunterReadTimeout(viper.GetViper())
			require.NoError(t, err)
			require.Equal(t, 350, got)
			t.Setenv(hunterReadTimeoutSetting.Environment, "0")
			config, err := buildHunterConfigChecked(genericHunterConfigSpec(""))
			require.NoError(t, err)
			require.Zero(t, *config.ReadTimeoutMS)
		})
	}
	for _, text := range []string{"0", "1", "'350'", "2147483647"} {
		v := viper.New()
		v.SetConfigType("yaml")
		require.NoError(t, v.ReadConfig(strings.NewReader("pcap_timeout_ms: "+text)))
		ms, err := resolveHunterReadTimeout(v)
		require.NoError(t, err)
		require.LessOrEqual(t, ms, pcaptypes.MaxPcapReadTimeoutMS)
	}
}
func TestHunterLegacyReadTimeoutEmptyIsNotMissing(t *testing.T) {
	t.Setenv(hunterLegacyReadTimeoutEnvironment, "")
	_, err := resolveHunterReadTimeout(viper.New())
	require.ErrorContains(t, err, "pcap_timeout_ms")
	t.Setenv(hunterReadTimeoutSetting.Environment, "200")
	ms, err := resolveHunterReadTimeout(viper.New())
	require.NoError(t, err)
	require.Equal(t, 200, ms)
}
