//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHunterCapturePayloadStrictSourcesBeforeEffects(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	value, err := resolveHunterCapturePayload(viper.New())
	require.NoError(t, err)
	require.Equal(t, capture.DefaultInputPayloadBytes, value)
	for _, raw := range []string{"0", "-1", "null", "true", "[]", "{}", "1.5", "'1MiB'", "18446744073709551616"} {
		t.Run(raw, func(t *testing.T) {
			*viper.GetViper() = *viper.New()
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte("hunter:\n  capture_payload_bytes: "+raw), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
			root := filepath.Join(t.TempDir(), "uncreated")
			viper.Set("hunter.debug_listen", "0.0.0.0:0")
			viper.Set("hunter.events.spool.dir", root)
			require.ErrorContains(t, HuntCmd.PersistentPreRunE(HuntCmd, nil), hunterCapturePayloadSetting.Key)
			_, err := os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
			t.Setenv(hunterCapturePayloadSetting.Environment, "12345")
			config, err := buildHunterConfigChecked(genericHunterConfigSpec(""))
			require.NoError(t, err)
			require.EqualValues(t, 12345, config.CapturePayloadBytes)
		})
	}
	for _, text := range []string{"", "0", "-1", "+1", " 1", "1e3", "18446744073709551616"} {
		t.Setenv(hunterCapturePayloadSetting.Environment, text)
		_, err = resolveHunterCapturePayload(viper.New())
		require.ErrorContains(t, err, hunterCapturePayloadSetting.Key)
	}
}
func TestHunterCapturePayloadFullWidthNative(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  capture_payload_bytes: 18446744073709551615")))
	value, err := resolveHunterCapturePayload(v)
	require.NoError(t, err)
	require.Equal(t, ^uint64(0), value)
}

func TestHunterCapturePayloadFlagControlsRuntime(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	*viper.GetViper() = *viper.New()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("hunter:\n  capture_payload_bytes: 97\n"), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
	setting := hunterCapturePayloadSetting
	flag := HuntCmd.PersistentFlags().Lookup(setting.Flag)
	require.NotNil(t, flag)
	old, changed := flag.Value.String(), flag.Changed
	t.Cleanup(func() { require.NoError(t, flag.Value.Set(old)); flag.Changed = changed })
	require.Same(t, flag, dnsHuntCmd.InheritedFlags().Lookup(setting.Flag))
	candidate := func() (uint64, error) {
		config, err := buildHunterConfigChecked(protocolHunterConfigSpec("dns", ""))
		return config.CapturePayloadBytes, err
	}
	value, err := candidate()
	require.NoError(t, err)
	require.EqualValues(t, 97, value)
	t.Setenv(setting.Environment, "98")
	value, err = candidate()
	require.NoError(t, err)
	require.EqualValues(t, 98, value)
	t.Setenv(setting.Environment, "invalid-lower-precedence-value")
	for _, tc := range []struct {
		arg   string
		bytes uint64
	}{
		{"01", 1}, {"18446744073709551615", ^uint64(0)},
	} {
		require.NoError(t, dnsHuntCmd.ParseFlags([]string{"--capture-payload-bytes=" + tc.arg}))
		value, err = candidate()
		require.NoError(t, err)
		require.Equal(t, tc.bytes, value)
	}
	for _, invalid := range []string{"-1", "+1", "0x10", "1.5", "1KiB", "18446744073709551616"} {
		require.ErrorContains(t, dnsHuntCmd.ParseFlags([]string{"--capture-payload-bytes=" + invalid}), setting.Key)
		value, err = candidate()
		require.NoError(t, err)
		require.Equal(t, ^uint64(0), value, "parse failure leaves the last accepted flag intact")
	}

	resources, err := hunterconfig.Resolve(viper.GetViper(), dnsHuntCmd.Flags())
	require.NoError(t, err)
	for _, context := range []string{"live", "offline"} {
		report, err := resources.Report(context)
		require.NoError(t, err)
		var found bool
		for _, row := range report.Resources {
			if row.Key == setting.Key {
				found = true
				require.Equal(t, cmdutil.SourceFlag, row.Source)
				require.Equal(t, value, row.Requested)
				require.Equal(t, value, row.Effective)
				require.Equal(t, "bytes", row.Unit)
				require.Equal(t, "active", row.Status)
				require.NotNil(t, row.RegularInputPayloadLimitBytes)
				require.EqualValues(t, uint64(13835058055282163711), *row.RegularInputPayloadLimitBytes)
			}
		}
		require.True(t, found)
	}

	require.NoError(t, dnsHuntCmd.ParseFlags([]string{"--capture-payload-bytes=0"}))
	require.ErrorContains(t, HuntCmd.PersistentPreRunE(dnsHuntCmd, nil), setting.Key+" must be positive")
	_, err = candidate()
	require.ErrorContains(t, err, setting.Key+" must be positive")
}
