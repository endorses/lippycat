//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/spf13/pflag"

	"github.com/stretchr/testify/require"
)

func TestHunterOfflinePacingStrictSelectionAndProjection(t *testing.T) {
	v, flags, path := hunterFilesFixture(t)
	flags.Bool("replay-pace", false, "")
	cmdutil.WrapBoolFlag(flags.Lookup("replay-pace"), hunterOfflinePaceSetting)
	require.NoError(t, flags.Set("read-file", path))
	require.NoError(t, flags.Set("packet-delivery-profile", "reliable"))
	common, err := resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.False(t, common.OfflinePace)
	t.Setenv(hunterOfflinePaceSetting.Environment, "true")
	common, err = resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.True(t, common.OfflinePace)
	var cfg hunter.Config
	common.apply(&cfg)
	require.True(t, cfg.OfflinePace)
	require.NoError(t, flags.Set("replay-pace", "false"))
	common, err = resolveHunterCommonConfig(v, flags)
	require.NoError(t, err)
	require.False(t, common.OfflinePace)
	require.Error(t, flags.Set("replay-pace", "1")) // strict wrapper registered on actual persistent flag
}
func TestHunterOfflinePacingRejectsLiveAndMalformed(t *testing.T) {
	for _, value := range []any{true, "tru", 1, []any{true}, map[string]any{"enabled": true}} {
		t.Run("value", func(t *testing.T) {
			v, flags, _ := hunterFilesFixture(t)
			v.Set(hunterOfflinePaceSetting.Key, value)
			_, err := resolveHunterCommonConfig(v, flags)
			require.Error(t, err)
		})
	}
}
func TestHunterOfflinePacingLoadedNullAndNativeBool(t *testing.T) {
	for _, value := range []string{"null", "1", "[]", "{}", "tru", "true", "false"} {
		t.Run(value, func(t *testing.T) {
			v, flags, path := hunterFilesFixture(t)
			require.NoError(t, flags.Set("read-file", path))
			require.NoError(t, flags.Set("packet-delivery-profile", "reliable"))
			file := filepath.Join(t.TempDir(), "selected.yaml")
			require.NoError(t, os.WriteFile(file, []byte("hunter:\n  offline:\n    pace: "+value+"\n"), 0600))
			require.NoError(t, cmdutil.LoadConfigFile(v, file))
			got, err := resolveHunterCommonConfig(v, flags)
			if value == "true" || value == "false" {
				require.NoError(t, err)
				require.Equal(t, value == "true", got.OfflinePace)
			} else {
				require.Error(t, err)
			}
		})
	}
}
func TestHunterOfflinePacingFlagStrictAndInherited(t *testing.T) {
	flag := HuntCmd.PersistentFlags().Lookup("replay-pace")
	require.NotNil(t, flag)
	require.Equal(t, "false", flag.DefValue)
	require.Error(t, flag.Value.Set("1"))
	for _, cmd := range HuntCmd.Commands() {
		require.NotNil(t, cmd.InheritedFlags().Lookup("replay-pace"), cmd.Name())
	}
	// Isolated strict registration avoids changing shared command globals.
	flags := pflag.NewFlagSet("pace", pflag.ContinueOnError)
	var selected bool
	cmdutil.RegisterBoolFlag(flags, &selected, hunterOfflinePaceSetting, "", "")
	require.NoError(t, flags.Parse([]string{"--replay-pace"}))
	require.True(t, selected)
	require.NoError(t, flags.Set("replay-pace", "false"))
	require.False(t, selected)

}
