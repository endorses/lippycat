//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapForwardingPayloadStrictSourcesBeforeEffects(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	value, err := resolveTapForwardingPayload(viper.New())
	require.NoError(t, err)
	require.Equal(t, payloadbudget.DefaultBytes, value)
	for _, raw := range []string{"0", "-1", "null", "true", "[]", "{}", "1.5", "'1MiB'", "18446744073709551616"} {
		t.Run(raw, func(t *testing.T) {
			*viper.GetViper() = *viper.New()
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte("tap:\n  forwarding_payload_bytes: "+raw), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), path))
			root := filepath.Join(t.TempDir(), "uncreated")
			viper.Set("tap.debug_listen", "0.0.0.0:0")
			viper.Set("tap.filters_file", filepath.Join(root, "filters.yaml"))
			require.ErrorContains(t, TapCmd.PersistentPreRunE(TapCmd, nil), tapForwardingPayloadSetting.Key)
			_, err := os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist)
			t.Setenv(tapForwardingPayloadSetting.Environment, "12345")
			config, err := tapSourceConfigChecked(processor.Config{}, "", protocolcatalog.MustLookup("generic"))
			require.NoError(t, err)
			require.EqualValues(t, 12345, config.ForwardingPayloadBytes)
		})
	}
	for _, text := range []string{"", "0", "-1", "+1", " 1", "1e3", "18446744073709551616"} {
		t.Setenv(tapForwardingPayloadSetting.Environment, text)
		_, err = resolveTapForwardingPayload(viper.New())
		require.ErrorContains(t, err, tapForwardingPayloadSetting.Key)
	}
}
func TestTapForwardingPayloadFullWidthNative(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("tap:\n  forwarding_payload_bytes: 18446744073709551615")))
	value, err := resolveTapForwardingPayload(v)
	require.NoError(t, err)
	require.Equal(t, ^uint64(0), value)
}
