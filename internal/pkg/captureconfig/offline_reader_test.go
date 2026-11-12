package captureconfig

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func offlineReaderSettingsFixture(t *testing.T) (OfflineReaderSettings, *viper.Viper, *pflag.FlagSet, cmdutil.OfflineSourceSettings, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.pcap")
	require.NoError(t, os.WriteFile(path, nil, 0600))
	settings := OfflineReaderSettings{Prefix: "test.offline", EnvironmentPrefix: "LIPPYCAT_TEST_OFFLINE"}
	flags := pflag.NewFlagSet("reader-limits", pflag.ContinueOnError)
	flags.SetOutput(&bytes.Buffer{})
	settings.RegisterFlags(flags)
	flags.StringArray("read-file", nil, "")
	source := cmdutil.OfflineSourceSettings{Files: cmdutil.StringListSetting{Key: "test.offline.files", Flag: "read-file", Environment: "LIPPYCAT_TEST_OFFLINE_FILES"}}
	return settings, viper.New(), flags, source, path
}

func TestOfflineReaderSettingsDefaultsAndArgumentBound(t *testing.T) {
	s, v, flags, source, path := offlineReaderSettingsFixture(t)
	files, limits, err := s.ResolveFiles(v, flags, source)
	require.NoError(t, err)
	require.Nil(t, files)
	require.Nil(t, limits, "live omission does not request a reader")
	paths := make([]string, capture.DefaultOfflineMaxFiles)
	for index := range paths {
		paths[index] = path
	}
	v.Set("test.offline.files", paths)
	files, limits, err = s.ResolveFiles(v, flags, source)
	require.NoError(t, err)
	require.Equal(t, paths, files, "duplicate arguments retain identity and order")
	require.Equal(t, capture.DefaultOfflineReaderLimits(), *limits)
	v.Set("test.offline.files", append(paths, path))
	_, _, err = s.ResolveFiles(v, flags, source)
	require.ErrorContains(t, err, "at most 1024")
	require.NoError(t, flags.Set("replay-max-files", "1025"))
	files, limits, err = s.ResolveFiles(v, flags, source)
	require.NoError(t, err)
	require.Len(t, files, 1025)
	require.Equal(t, uint32(1025), limits.MaxFiles)
}

func TestOfflineReaderSettingsAllLimitsResolveWithPrecedence(t *testing.T) {
	s, v, flags, source, path := offlineReaderSettingsFixture(t)
	v.Set("test.offline.files", []string{path})
	for _, setting := range s.Settings() {
		v.Set(setting.Key, "malformed lower priority")
		t.Setenv(setting.Environment, "malformed lower priority")
		require.NoError(t, flags.Set(setting.Flag, strconv.FormatUint(setting.Default, 10)))
	}
	_, limits, err := s.ResolveFiles(v, flags, source)
	require.NoError(t, err)
	require.Equal(t, capture.DefaultOfflineReaderLimits(), *limits)
}

func TestOfflineReaderSettingsRejectInvalidNativeAndRelationships(t *testing.T) {
	for _, value := range []string{"0", "-1", "1.5", "true", "null", "[]", "{}", "\"1 MiB\"", "18446744073709551616"} {
		t.Run(strings.ReplaceAll(value, "/", "_"), func(t *testing.T) {
			s, v, flags, source, path := offlineReaderSettingsFixture(t)
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader("test:\n  offline:\n    files: ["+strconv.Quote(path)+"]\n    max_packet_bytes: "+value+"\n")))
			_, _, err := s.ResolveFiles(v, flags, source)
			require.Error(t, err)
		})
	}
	s, v, flags, source, path := offlineReaderSettingsFixture(t)
	v.Set("test.offline.files", []string{path})
	v.Set("test.offline.max_record_bytes", capture.DefaultOfflineMaxPacketBytes)
	_, _, err := s.ResolveFiles(v, flags, source)
	require.ErrorContains(t, err, "max_packet_bytes + 16")
}

func TestOfflineReaderSettingsExplicitLiveLimitsRejectBeforeFiles(t *testing.T) {
	s, v, flags, source, _ := offlineReaderSettingsFixture(t)
	for _, setting := range s.Settings() {
		t.Run(setting.Key, func(t *testing.T) {
			local := viper.New()
			local.Set(setting.Key, setting.Default)
			_, _, err := s.ResolveFiles(local, flags, source)
			require.ErrorContains(t, err, "require offline files")
		})
	}
	_, limits, err := s.ResolveFiles(v, flags, source)
	require.NoError(t, err)
	require.Nil(t, limits)
}
