//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/packetdedup"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func loadTapPacketDedupFixture(t *testing.T, v *viper.Viper, section string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("tap:\n  insecure: true\n  debug_listen: 0.0.0.0:0\n  packet_dedup:"+section+"\n"), 0600))
	require.NoError(t, cmdutil.LoadConfigFile(v, path))
}

func TestTapPacketDedupSelectionAndPreparedSnapshot(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	v := viper.GetViper()
	v.AutomaticEnv()
	cmd := &cobra.Command{}

	requested, err := resolveTapPacketDedup(v)
	require.NoError(t, err)
	require.Equal(t, packetdedup.Settings{}, requested)
	effective, err := requested.Normalize()
	require.NoError(t, err)
	require.Equal(t, packetdedup.Settings{Window: 2 * time.Second, MaxEntries: 10000, MaxBytes: 32 << 20}, effective)

	loadTapPacketDedupFixture(t, v, "\n    enabled: true\n    window: 1200ms\n    max_entries: 42\n    max_bytes: '8192'")
	requested, err = resolveTapPacketDedup(v)
	require.NoError(t, err)
	require.Equal(t, packetdedup.Settings{Enabled: true, Window: 1200 * time.Millisecond, MaxEntries: 42, MaxBytes: 8192}, requested)

	t.Setenv("LIPPYCAT_TAP_PACKET_DEDUP_ENABLED", "FALSE")
	t.Setenv("LIPPYCAT_TAP_PACKET_DEDUP_WINDOW", "0")
	t.Setenv("LIPPYCAT_TAP_PACKET_DEDUP_MAX_ENTRIES", "0")
	t.Setenv("LIPPYCAT_TAP_PACKET_DEDUP_MAX_BYTES", "9223372036854775807")
	require.NoError(t, prepareTapPacketDedup(cmd))
	prepared := tapPreparedPacketDedup(cmd)
	require.NotNil(t, prepared)
	require.Equal(t, packetdedup.Settings{MaxBytes: 9223372036854775807}, *prepared)
	t.Setenv("LIPPYCAT_TAP_PACKET_DEDUP_ENABLED", "true")
	t.Setenv("LIPPYCAT_TAP_PACKET_DEDUP_MAX_BYTES", "0")
	require.Equal(t, *prepared, *tapPreparedPacketDedup(cmd))
	requested, err = resolveTapPacketDedup(v)
	require.NoError(t, err)
	require.Equal(t, packetdedup.Settings{Enabled: true}, requested)
}

func TestTapPacketDedupRejectsMalformedConfigurationBeforeDebugStart(t *testing.T) {
	previous, previousContext := *viper.GetViper(), TapCmd.Context()
	t.Cleanup(func() {
		*viper.GetViper() = previous
		TapCmd.SetContext(previousContext)
	})
	t.Setenv("LIPPYCAT_PRODUCTION", "false")
	for _, invalid := range []struct{ section, key string }{
		{" null", tapPacketDedupKey},
		{" 'malformed'", tapPacketDedupKey},
		{"\n    enabled: 1", tapPacketDedupEnabled.Key},
		{"\n    enabled: null", tapPacketDedupEnabled.Key},
		{"\n    max_entries: -1", tapPacketDedupEntries.Key},
		{"\n    max_entries: false", tapPacketDedupEntries.Key},
		{"\n    max_bytes: 9223372036854775808", tapPacketDedupBytes.Key},
		{"\n    window: 2000", tapPacketDedupKey + ".window"},
		{"\n    window: 0.01ns", tapPacketDedupKey + ".window"},
		{"\n    window: null", tapPacketDedupKey + ".window"},
	} {
		viper.Reset()
		loadTapPacketDedupFixture(t, viper.GetViper(), invalid.section)
		require.ErrorContains(t, TapCmd.PersistentPreRunE(TapCmd, nil), invalid.key)
	}

	viper.Reset()
	loadTapPacketDedupFixture(t, viper.GetViper(), "\n    enabled: null\n    window: 0")
	t.Setenv("LIPPYCAT_TAP_PACKET_DEDUP_ENABLED", "true")
	selected, err := resolveTapPacketDedup(viper.GetViper())
	require.NoError(t, err)
	require.Equal(t, packetdedup.Settings{Enabled: true}, selected)
	for _, invalid := range []struct{ env, input, key string }{
		{"LIPPYCAT_TAP_PACKET_DEDUP_ENABLED", "1", tapPacketDedupEnabled.Key},
		{"LIPPYCAT_TAP_PACKET_DEDUP_WINDOW", "-0", tapPacketDedupKey + ".window"},
		{"LIPPYCAT_TAP_PACKET_DEDUP_MAX_ENTRIES", "0x10", tapPacketDedupEntries.Key},
		{"LIPPYCAT_TAP_PACKET_DEDUP_MAX_BYTES", "", tapPacketDedupBytes.Key},
	} {
		t.Run(invalid.env, func(t *testing.T) {
			t.Setenv(invalid.env, invalid.input)
			_, err := resolveTapPacketDedup(viper.GetViper())
			require.ErrorContains(t, err, invalid.key)
		})
	}
}
