package hunterconfig

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func clearHTTPResourceEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		HTTPPortsSetting.Environment, HTTPMaxSessionsSetting.Environment, HTTPCaptureBodySetting.Environment,
		HTTPMaxBodySizeSetting.Environment, HTTPBufferBytesSetting.Environment, HTTPMaxHeaderBytesSetting.Environment,
	} {
		t.Setenv(key, "")
		require.NoError(t, os.Unsetenv(key))
	}
}

func TestHTTPResourcesPrecedence(t *testing.T) {
	clearHTTPResourceEnvironment(t)
	v := viper.New()
	flags := pflag.NewFlagSet("http", pflag.ContinueOnError)
	flags.String(HTTPPortsSetting.Flag, HTTPPortsSetting.Default, "")
	var sessions int
	cmdutil.RegisterCountFlag(flags, &sessions, HTTPMaxSessionsSetting, "", "")
	require.NoError(t, v.BindPFlag(HTTPPortsSetting.Key, flags.Lookup(HTTPPortsSetting.Flag)))
	require.NoError(t, v.BindPFlag(HTTPMaxSessionsSetting.Key, flags.Lookup(HTTPMaxSessionsSetting.Flag)))

	check := func(ports []int, maxSessions int, portsSource, sessionsSource cmdutil.SettingSource) {
		t.Helper()
		resources, err := ResolveHTTPResources(v, flags)
		require.NoError(t, err)
		require.Equal(t, ports, resources.Ports)
		require.Equal(t, maxSessions, resources.MaxSessions)
		require.Equal(t, map[string]cmdutil.SettingSource{
			HTTPPortsSetting.Key: portsSource, HTTPMaxSessionsSetting.Key: sessionsSource,
			HTTPCaptureBodySetting.Key: cmdutil.SourceDefault, HTTPMaxBodySizeSetting.Key: cmdutil.SourceDefault,
			HTTPBufferBytesSetting.Key: cmdutil.SourceDefault, HTTPMaxHeaderBytesSetting.Key: cmdutil.SourceDefault,
		}, resources.Sources)
	}
	check([]int{80, 8080, 8000, 3000, 8888}, 1000, cmdutil.SourceDefault, cmdutil.SourceDefault)
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  http:\n    ports: ' 00001, 443 ,65535'\n    max_sessions: 3\n")))
	check([]int{1, 443, 65535}, 3, cmdutil.SourceViper, cmdutil.SourceViper)
	t.Setenv(HTTPMaxSessionsSetting.Environment, "5")
	check([]int{1, 443, 65535}, 5, cmdutil.SourceViper, cmdutil.SourceEnvironment)
	t.Setenv(HTTPPortsSetting.Environment, "18080")
	require.NoError(t, flags.Set(HTTPMaxSessionsSetting.Flag, "7"))
	check([]int{18080}, 7, cmdutil.SourceEnvironment, cmdutil.SourceFlag)
	require.NoError(t, flags.Set(HTTPPortsSetting.Flag, "18081"))
	t.Setenv(HTTPPortsSetting.Environment, "invalid")
	t.Setenv(HTTPMaxSessionsSetting.Environment, "invalid")
	check([]int{18081}, 7, cmdutil.SourceFlag, cmdutil.SourceFlag)
}

func TestHTTPResourcesRejectMalformedSelectedValues(t *testing.T) {
	clearHTTPResourceEnvironment(t)
	for _, tc := range []struct {
		key    string
		values []any
	}{
		{HTTPPortsSetting.Key, []any{42, []string{"80"}, "", "0", "65536", "80,080", "80,", "+80", "８０", "SECRET", strings.Repeat("1,", 65535) + "2"}},
		{HTTPMaxSessionsSetting.Key, []any{false, 0, -1, "2.5", "SECRET"}},
		{HTTPMaxBodySizeSetting.Key, []any{false, 0, -1, "2.5", "SECRET"}},
		{HTTPBufferBytesSetting.Key, []any{false, 0, -1, "2.5", "SECRET"}},
		{HTTPMaxHeaderBytesSetting.Key, []any{false, 0, -1, "2.5", "SECRET"}},
		{HTTPCaptureBodySetting.Key, []any{0, "1", "SECRET"}},
	} {
		for _, value := range tc.values {
			v := viper.New()
			v.Set(tc.key, value)
			_, err := ResolveHTTPResources(v, nil)
			require.ErrorContains(t, err, tc.key)
			require.NotContains(t, err.Error(), "SECRET")
		}
	}
}
