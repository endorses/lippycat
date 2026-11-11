//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapOfflinePacingEveryProtocolAndPrecedence(t *testing.T) {
	path, flags := tapOfflineFixture(t)
	flags.Bool("replay-pace", false, "")
	cmdutil.WrapBoolFlag(flags.Lookup("replay-pace"), tapOfflinePaceSetting)
	require.NoError(t, flags.Set("read-file", path))
	t.Setenv(tapOfflinePaceSetting.Environment, "true")
	for _, name := range []string{"generic", "dns", "http", "tls", "email", "voip", "radius"} {
		cfg, err := tapSourceConfigChecked(processor.Config{}, "", protocolcatalog.MustLookup(name))
		require.NoError(t, err)
		require.True(t, cfg.OfflinePace, name)
	}
	require.NoError(t, flags.Set("replay-pace", "false"))
	cfg, err := tapSourceConfigChecked(processor.Config{}, "", protocolcatalog.MustLookup("generic"))
	require.NoError(t, err)
	require.False(t, cfg.OfflinePace)
	require.Error(t, flags.Set("replay-pace", "1"))
}
func TestTapOfflinePacingRejectsLiveAndMalformed(t *testing.T) {
	for _, value := range []any{true, "tru", 1, []any{true}, map[string]any{"enabled": true}} {
		t.Run("value", func(t *testing.T) {
			_, _ = tapOfflineFixture(t)
			viper.Set(tapOfflinePaceSetting.Key, value)
			_, err := tapSourceConfigChecked(processor.Config{}, "", protocolcatalog.MustLookup("generic"))
			require.Error(t, err)
		})
	}
}
func TestTapOfflinePacingLoadedNullAndNativeBool(t *testing.T) {
	for _, value := range []string{"null", "1", "[]", "{}", "tru", "true", "false"} {
		t.Run(value, func(t *testing.T) {
			path, flags := tapOfflineFixture(t)
			require.NoError(t, flags.Set("read-file", path))
			file := filepath.Join(t.TempDir(), "selected.yaml")
			require.NoError(t, os.WriteFile(file, []byte("tap:\n  offline:\n    pace: "+value+"\n"), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(viper.GetViper(), file))
			cfg, err := tapSourceConfigChecked(processor.Config{}, "", protocolcatalog.MustLookup("generic"))
			if value == "true" || value == "false" {
				require.NoError(t, err)
				require.Equal(t, value == "true", cfg.OfflinePace)
			} else {
				require.Error(t, err)
			}
		})
	}
}
func TestTapOfflinePacingFlagStrictAndInherited(t *testing.T) {
	flag := TapCmd.PersistentFlags().Lookup("replay-pace")
	require.NotNil(t, flag)
	require.Equal(t, "false", flag.DefValue)
	require.Error(t, flag.Value.Set("1"))
	for _, cmd := range TapCmd.Commands() {
		require.NotNil(t, cmd.InheritedFlags().Lookup("replay-pace"), cmd.Name())
	}
}
