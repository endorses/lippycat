package cmdutil

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func sourceFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet, OfflineSourceSettings, string) {
	t.Helper()
	v := viper.New()
	flags := pflag.NewFlagSet("files", pflag.ContinueOnError)
	flags.StringArray("read-file", nil, "")
	flags.StringSlice("interface", []string{"any"}, "")
	flags.Int("snaplen", 262144, "")
	flags.Bool("promisc", false, "")
	settings := OfflineSourceSettings{Files: StringListSetting{Key: "hunter.offline.files", Flag: "read-file", Environment: "LIPPYCAT_TEST_OFFLINE_FILES"}, MaxFiles: 64,
		Live: []SourceSetting{{Key: "hunter.interfaces", Flag: "interface", Environment: "LIPPYCAT_TEST_LIVE_INTERFACES"}, {Key: "hunter.capture.snaplen", Flag: "snaplen"}, {Key: "promiscuous", Flag: "promisc"}}}
	for _, setting := range settings.Live {
		require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	}
	require.NoError(t, v.BindPFlag(settings.Files.Key, flags.Lookup("read-file")))
	for _, key := range []string{settings.Files.Environment, settings.Live[0].Environment} {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
	path := filepath.Join(t.TempDir(), "literal, spaced.pcap")
	require.NoError(t, os.WriteFile(path, nil, 0600))
	return v, flags, settings, path
}

func TestOfflineSourceFlagOrderLiteralCommasAndExplicitDefaults(t *testing.T) {
	v, flags, settings, path := sourceFixture(t)
	files, err := settings.Resolve(v, flags)
	require.NoError(t, err)
	require.Nil(t, files)
	require.NoError(t, flags.Parse([]string{"--read-file", path, "--read-file", path}))
	files, err = settings.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{path, path}, files)
	for _, setting := range []struct{ flag, value string }{{"interface", "any"}, {"snaplen", "262144"}, {"promisc", "false"}} {
		v, flags, settings, path := sourceFixture(t)
		require.NoError(t, flags.Set("read-file", path))
		require.NoError(t, flags.Set(setting.flag, setting.value))
		_, err := settings.Resolve(v, flags)
		require.ErrorContains(t, err, "explicit live setting")
	}
}

func TestOfflineSourceFileEnvironmentCLIAndNativeListPrecedence(t *testing.T) {
	v, flags, settings, path := sourceFixture(t)
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  offline:\n    files: [\"missing.pcap\"]\n")))
	t.Setenv(settings.Files.Environment, fmt.Sprintf("%q,%q", path, path))
	files, err := settings.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{path, path}, files)
	t.Setenv(settings.Files.Environment, "invalid\"csv")
	require.NoError(t, flags.Set("read-file", path))
	files, err = settings.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{path}, files)
	v, flags, settings, path = sourceFixture(t)
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(fmt.Sprintf("hunter:\n  offline:\n    files: [%q, %q]\n", path, path))))
	files, err = settings.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{path, path}, files)
}

func TestOfflineSourceRejectsExplicitLiveAcrossSources(t *testing.T) {
	for _, source := range []string{"set", "environment", "yaml", "null ancestor"} {
		v, flags, settings, path := sourceFixture(t)
		require.NoError(t, flags.Set("read-file", path))
		switch source {
		case "set":
			v.Set("hunter.capture.snaplen", 262144)
		case "environment":
			t.Setenv(settings.Live[0].Environment, "any")
		case "yaml":
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader("promiscuous: false\n")))
		case "null ancestor":
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  capture: null\n")))
		}
		_, err := settings.Resolve(v, flags)
		require.ErrorContains(t, err, "explicit live setting", source)
	}
}

func TestOfflineSourceRejectsEmptyMalformedAndBoundedInputs(t *testing.T) {
	for _, input := range []any{[]string{}, []string{""}, []string{"missing.pcap"}, []any{42}, "not-a-list", nil} {
		v, flags, settings, _ := sourceFixture(t)
		v.SetConfigType("yaml")
		if input == nil {
			require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  offline:\n    files: null\n")))
		} else {
			v.Set(settings.Files.Key, input)
		}
		_, err := settings.Resolve(v, flags)
		require.Error(t, err)
	}
	v, flags, settings, path := sourceFixture(t)
	v.Set(settings.Files.Key, []string{filepath.Dir(path)})
	_, err := settings.Resolve(v, flags)
	require.ErrorContains(t, err, "regular files")
	paths := make([]string, 64)
	for i := range paths {
		paths[i] = path
	}
	v.Set(settings.Files.Key, paths)
	files, err := settings.Resolve(v, flags)
	require.NoError(t, err)
	require.Len(t, files, 64)
	v.Set(settings.Files.Key, append(paths, path))
	_, err = settings.Resolve(v, flags)
	require.ErrorContains(t, err, "at most 64")
}
