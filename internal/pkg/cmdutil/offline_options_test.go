package cmdutil

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOfflineSourceRejectsUnsupportedOptionsWithoutIgnoringRequest(t *testing.T) {
	for _, key := range []string{"count", "repeat", "repeat_count", "order", "sort", "timestamp_sort", "future.nested"} {
		for _, value := range []string{"0", "1", "-1", "unlimited", "timestamp", "false", "null"} {
			t.Run(key+"/"+value, func(t *testing.T) {
				v, flags, settings, path := sourceFixture(t)
				require.NoError(t, flags.Set("read-file", path))
				v.SetConfigType("yaml")
				require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  offline:\n    "+key+": "+value+"\n")))
				_, err := settings.Resolve(v, flags)
				require.ErrorContains(t, err, "unsupported offline setting hunter.offline."+key)
				require.ErrorContains(t, err, "one finite source-order pass")
			})
		}
	}
}

func TestOfflineSourceRejectsUnsupportedEnvironmentEvenEmptyAndWithoutFiles(t *testing.T) {
	for _, suffix := range []string{"COUNT", "REPEAT", "ORDER", "TIMESTAMP_SORT"} {
		for _, value := range []string{"", "0", "unlimited", "timestamp"} {
			t.Run(suffix+"/"+value, func(t *testing.T) {
				v, flags, settings, _ := sourceFixture(t)
				name := "LIPPYCAT_TEST_OFFLINE_" + suffix
				t.Setenv(name, value)
				_, err := settings.Resolve(v, flags)
				require.ErrorContains(t, err, "unsupported offline environment setting "+name)
				if value != "" {
					require.NotContains(t, err.Error(), "="+value)
				}
			})
		}
	}
}

func TestOfflineSourceKnownOverridesRemainValidAndOtherRolesIsolated(t *testing.T) {
	v, flags, settings, path := sourceFixture(t)
	settings.Options = []SourceSetting{{Key: "hunter.offline.pace", Environment: "LIPPYCAT_TEST_OFFLINE_PACE"}}
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  offline:\n    files: [missing]\n    pace: false\ntap:\n  offline:\n    repeat: 0\nprocessor:\n  arbitrary: {sort: timestamp}\n")))
	t.Setenv("LIPPYCAT_TEST_OFFLINE_FILES", "malformed\"csv")
	t.Setenv("LIPPYCAT_TEST_OFFLINE_PACE", "false")
	t.Setenv("LIPPYCAT_TAP_OFFLINE_REPEAT", "0")
	require.NoError(t, flags.Set("read-file", path))
	files, err := settings.Resolve(v, flags)
	require.NoError(t, err)
	require.Equal(t, []string{path}, files)
}
