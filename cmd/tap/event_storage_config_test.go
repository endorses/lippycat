//go:build tap || all

package tap

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapEventStorageFixture(t *testing.T) func(string) {
	t.Helper()
	ctx, previous := TapCmd.Context(), *viper.GetViper()
	t.Cleanup(func() {
		*viper.GetViper() = previous
		TapCmd.SetContext(ctx)
	})
	viper.Reset()
	v := viper.GetViper()
	v.AutomaticEnv()
	v.SetDefault("tap.insecure", true)
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	for _, setting := range []cmdutil.StringSetting{tapEventSpoolDirSetting, tapEventIngressProfileSetting, tapEventWALDirSetting} {
		flag := eventTransportFlags.Lookup(setting.Flag)
		before, changed := flag.Value.String(), flag.Changed
		t.Cleanup(func() {
			require.NoError(t, flag.Value.Set(before))
			flag.Changed = changed
		})
		require.Equal(t, "string", flag.Value.Type())
		require.Equal(t, setting.Default, flag.DefValue)
		require.NoError(t, flag.Value.Set(flag.DefValue))
		flag.Changed = false
		require.NoError(t, v.BindPFlag(setting.Key, flag))
		require.NoError(t, v.BindEnv(setting.Key, setting.Environment))
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
		t.Setenv(strings.ToUpper(setting.Key), "unrelated dotted setting")
	}
	return func(data string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(path, []byte(data), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(v, path))
	}
}

func TestTapEventStorageSelection(t *testing.T) {
	write := tapEventStorageFixture(t)
	check := func(prepared *tapEventTransportSettings, spool, profile, wal string) {
		t.Helper()
		var config processor.Config
		require.NoError(t, applyTapEventTransportConfig(&config, prepared))
		require.Equal(t, spool, config.UpstreamEventSpoolDirectory)
		require.Equal(t, profile, config.EventIngressProfile)
		require.Equal(t, wal, config.EventIngressWALDirectory)
	}
	check(nil, "/var/tmp/lippycat-tap-event-spool", "memory_only", "")
	write("tap:\n  events:\n    spool:\n      dir: 'case Sensitive spool'\n    ingress:\n      profile: RELIABLE\n      wal_dir: ./yaml-wal\n")
	check(nil, "case Sensitive spool", "reliable", "./yaml-wal")
	t.Setenv(tapEventSpoolDirSetting.Environment, "env spool")
	t.Setenv(tapEventIngressProfileSetting.Environment, "MeMoRy-OnLy")
	t.Setenv(tapEventWALDirSetting.Environment, "env wal")
	check(nil, "env spool", "memory_only", "env wal")
	require.NoError(t, eventTransportFlags.Set(tapEventSpoolDirSetting.Flag, ""))
	require.NoError(t, eventTransportFlags.Set(tapEventIngressProfileSetting.Flag, "MEMORY_ONLY"))
	require.NoError(t, eventTransportFlags.Set(tapEventWALDirSetting.Flag, ""))
	require.NoError(t, prepareTapEventTransport(TapCmd))
	prepared := tapPreparedEventTransport(TapCmd)
	require.NotNil(t, prepared)
	for _, setting := range []cmdutil.StringSetting{tapEventSpoolDirSetting, tapEventIngressProfileSetting, tapEventWALDirSetting} {
		eventTransportFlags.Lookup(setting.Flag).Changed = false
	}
	t.Setenv(tapEventIngressProfileSetting.Environment, "reliable")
	check(nil, "env spool", "reliable", "env wal")
	check(prepared, "", "memory_only", "")
	t.Setenv(tapEventWALDirSetting.Environment, "")
	err := prepareTapEventTransport(TapCmd)
	require.ErrorContains(t, err, tapEventWALDirSetting.Key)
	t.Setenv(tapEventIngressProfileSetting.Environment, "memory-only")
	t.Setenv(tapEventSpoolDirSetting.Environment, "")
	t.Setenv(tapForwardModeSetting.Environment, "events")
	require.ErrorContains(t, prepareTapEventTransport(TapCmd), tapEventSpoolDirSetting.Key)
	t.Setenv(tapEventDeliverySetting.Environment, "memory-only")
	require.NoError(t, prepareTapEventTransport(TapCmd))
	viper.Set("tap.processor_addr", "localhost:55555")
	require.ErrorContains(t, prepareTapEventTransport(TapCmd), tapEventSpoolDirSetting.Key)
	config := processor.Config{UpstreamAddr: "localhost:55555"}
	require.ErrorContains(t, applyTapEventTransportConfig(&config, nil), tapEventSpoolDirSetting.Key)
}

func TestTapEventStorageRejectsMalformedInputsBeforeDebugOrStores(t *testing.T) {
	write := tapEventStorageFixture(t)
	work := t.TempDir()
	t.Chdir(work)
	const base = "tap:\n  insecure: true\n  debug_listen: 0.0.0.0:0\n  forward_mode: events\n  events:\n    delivery_profile: memory-only\n"
	check := func(t *testing.T, key string) {
		t.Helper()
		err := TapCmd.PersistentPreRunE(TapCmd, nil)
		require.ErrorContains(t, err, key)
		require.NotContains(t, err.Error(), "sensitive")
		config := processor.Config{
			ListenAddr: "127.0.0.1:0", ProcessorID: "test-tap", UpstreamAddr: "127.0.0.1:55555",
			FilterFile: filepath.Join(work, "policy", "filters.yaml"),
		}
		runtime, err := newTapRuntime(config, "", protocolcatalog.MustLookup("generic"), tapRuntimeHooks{})
		if runtime != nil {
			t.Cleanup(func() { require.NoError(t, runtime.processor.Shutdown()) })
		}
		require.ErrorContains(t, err, key)
		require.NotContains(t, err.Error(), "sensitive")
		entries, err := os.ReadDir(work)
		require.NoError(t, err)
		require.Empty(t, entries)
	}
	for _, tc := range []struct {
		setting  cmdutil.StringSetting
		template string
	}{
		{tapEventSpoolDirSetting, "    spool:\n      dir: %s\n"},
		{tapEventWALDirSetting, "    ingress:\n      profile: reliable\n      wal_dir: %s\n"},
		{tapEventIngressProfileSetting, "    ingress:\n      profile: %s\n"},
	} {
		t.Run(tc.setting.Flag, func(t *testing.T) {
			for _, invalid := range []string{"null", "false", "12345", "[]", "{sensitive: text}", `"sensitive\0path"`} {
				write(base + fmt.Sprintf(tc.template, invalid))
				check(t, tc.setting.Key)
			}
		})
	}
	write(base)
	for _, invalid := range []string{"", " sensitive ", "sensitive-choice"} {
		t.Setenv(tapEventIngressProfileSetting.Environment, invalid)
		check(t, tapEventIngressProfileSetting.Key)
	}
}
