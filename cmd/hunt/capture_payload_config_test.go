//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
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
