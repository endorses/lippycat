//go:build tap || all

package tap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapHTTPConfigFixture(t *testing.T) (*viper.Viper, *cobra.Command) {
	t.Helper()
	v := viper.New()
	cmd := &cobra.Command{Use: "http"}
	settings := []cmdutil.StringSetting{tapHTTPPortsSetting}
	for _, item := range []struct{ leaf, flag string }{
		{"host_pattern", "host"}, {"path_pattern", "path"}, {"methods", "method"}, {"status_codes", "status"}, {"user_agent_pattern", "user-agent"}, {"content_type_pattern", "content-type"},
		{"hosts_file", "hosts-file"}, {"paths_file", "paths-file"}, {"user_agents_file", "user-agents-file"}, {"content_types_file", "content-types-file"}, {"keywords_file", "keywords-file"}, {"tls_keylog", "tls-keylog"}, {"tls_keylog_pipe", "tls-keylog-pipe"},
	} {
		settings = append(settings, tapHTTPTextSetting(item.leaf, item.flag, ""))
	}
	for _, s := range settings {
		t.Setenv(s.Environment, "")
		require.NoError(t, os.Unsetenv(s.Environment))
		cmd.Flags().String(s.Flag, s.Default, "")
		require.NoError(t, v.BindPFlag(s.Key, cmd.Flags().Lookup(s.Flag)))
	}
	for _, s := range []cmdutil.CountSetting{tapHTTPBodySizeSetting, tapHTTPBufferBytesSetting, tapHTTPMaxSessionsSetting, tapHTTPHeaderBytesSetting} {
		t.Setenv(s.Environment, "")
		require.NoError(t, os.Unsetenv(s.Environment))
		var dst int
		cmdutil.RegisterCountFlag(cmd.Flags(), &dst, s, "", "")
		require.NoError(t, v.BindPFlag(s.Key, cmd.Flags().Lookup(s.Flag)))
	}
	var capture bool
	cmdutil.RegisterBoolFlag(cmd.Flags(), &capture, tapHTTPCaptureBodySetting, "", "")
	t.Setenv(tapHTTPCaptureBodySetting.Environment, "")
	require.NoError(t, os.Unsetenv(tapHTTPCaptureBodySetting.Environment))
	require.NoError(t, v.BindPFlag(tapHTTPCaptureBodySetting.Key, cmd.Flags().Lookup(tapHTTPCaptureBodySetting.Flag)))
	return v, cmd
}
func tapHTTPReadYAML(t *testing.T, v *viper.Viper, text string) {
	t.Helper()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(text)))
}

func TestTapHTTPConfigSelectedValuesDriveNativeAndCanonicalAnalysis(t *testing.T) {
	v, cmd := tapHTTPConfigFixture(t)
	c, err := resolveTapHTTPConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{80, 8080, 8000, 3000, 8888}, c.Ports)
	require.False(t, c.CaptureBody)
	require.Equal(t, 64<<20, c.BufferBytes)
	tapHTTPReadYAML(t, v, "tap:\n  http:\n    ports: '18080'\n    host_pattern: '*.example.test'\n    path_pattern: '/api/*'\n    methods: 'post,put'\n    status_codes: '2xx,400-499'\n    user_agent_pattern: 'Agent*'\n    content_type_pattern: 'text/*'\n    capture_body: true\n    max_body_size: 128\n    buffer_bytes: 8388608\n    max_sessions: 8\n    max_header_bytes: 4096\n")
	before := v.AllSettings()
	c, err = resolveTapHTTPConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, before, v.AllSettings())
	require.Equal(t, []int{18080}, c.Ports)
	require.Equal(t, []string{"POST", "PUT"}, c.Content.Methods)
	native, err := c.streamProcessorConfig(32)
	require.NoError(t, err)
	canonical, err := c.analysisConfig()
	require.NoError(t, err)
	require.Equal(t, []uint16{18080}, native.Stream.ServerPorts)
	require.Equal(t, native.Stream.ServerPorts, canonical.Ports)
	require.Equal(t, native.Stream.MaxHeaderBytes, canonical.MaxHeaderBytes)
	require.Equal(t, native.Stream.MaxBodySize, canonical.MaxBodySize)
	require.True(t, native.Stream.CaptureBody && canonical.CaptureBody)
	require.Equal(t, native.Buffer.MaxBytes, canonical.MaxRetainedBytes)
	require.Equal(t, 32, native.Buffer.MaxPackets)
	message := &types.HTTPMetadata{Type: "response", Host: "api.example.test", Path: "/api/x", Method: "POST", StatusCode: 200, UserAgent: "Agent1", ContentType: "text/plain"}
	require.True(t, canonical.Selector.MatchHTTPMessage(eventanalysis.HTTPMessageSelectionInput{Metadata: message}))
	message.UserAgent = "other"
	require.False(t, canonical.Selector.MatchHTTPMessage(eventanalysis.HTTPMessageSelectionInput{Metadata: message}))
	t.Setenv(tapHTTPPortsSetting.Environment, "28080")
	t.Setenv(tapHTTPCaptureBodySetting.Environment, "false")
	t.Setenv("LIPPYCAT_TAP_HTTP_HOST_PATTERN", "")
	c, err = resolveTapHTTPConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{28080}, c.Ports)
	require.False(t, c.CaptureBody)
	require.Empty(t, c.Content.HostPatterns)
	require.NoError(t, cmd.Flags().Set("http-port", "38080"))
	require.NoError(t, cmd.Flags().Set("capture-body", "true"))
	require.NoError(t, cmd.Flags().Set("host", "flag.test"))
	t.Setenv(tapHTTPPortsSetting.Environment, "SECRET-invalid")
	c, err = resolveTapHTTPConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{38080}, c.Ports)
	require.True(t, c.CaptureBody)
	require.Equal(t, []string{"flag.test"}, c.Content.HostPatterns)
}

func TestTapHTTPConfigRejectsMalformedSelectedValues(t *testing.T) {
	for _, raw := range []string{"80", "null", "true", "[]", "{}"} {
		v, cmd := tapHTTPConfigFixture(t)
		tapHTTPReadYAML(t, v, "tap:\n  http:\n    ports: "+raw+"\n")
		_, err := resolveTapHTTPConfig(v, cmd.Flags())
		require.ErrorContains(t, err, tapHTTPPortsSetting.Key)
		t.Setenv(tapHTTPPortsSetting.Environment, "18080")
		_, err = resolveTapHTTPConfig(v, cmd.Flags())
		require.NoError(t, err)
	}
	for _, item := range []struct{ flag, value string }{
		{"http-port", ""}, {"http-port", "80,080"}, {"http-port", "0"}, {"http-port", "+80"}, {"http-port", "65536"},
		{"method", "GET,,POST"}, {"method", "BAD METHOD"}, {"status", "099"}, {"status", "599-100"}, {"status", "6xx"}, {"host", "bad/path"}, {"path", "unescaped path"},
	} {
		v, cmd := tapHTTPConfigFixture(t)
		require.NoError(t, cmd.Flags().Set(item.flag, item.value))
		_, err := resolveTapHTTPConfig(v, cmd.Flags())
		require.Error(t, err, item.flag+"="+item.value)
	}
	for _, s := range []cmdutil.CountSetting{tapHTTPBodySizeSetting, tapHTTPBufferBytesSetting, tapHTTPMaxSessionsSetting, tapHTTPHeaderBytesSetting} {
		v, cmd := tapHTTPConfigFixture(t)
		t.Setenv(s.Environment, "0")
		_, err := resolveTapHTTPConfig(v, cmd.Flags())
		require.ErrorContains(t, err, s.Key)
		t.Setenv(s.Environment, "SECRET-invalid")
		_, err = resolveTapHTTPConfig(v, cmd.Flags())
		require.Error(t, err)
		require.NotContains(t, err.Error(), "SECRET")
	}
	for _, raw := range []string{"0", "1", "yes", ""} {
		v, cmd := tapHTTPConfigFixture(t)
		t.Setenv(tapHTTPCaptureBodySetting.Environment, raw)
		_, err := resolveTapHTTPConfig(v, cmd.Flags())
		require.ErrorContains(t, err, tapHTTPCaptureBodySetting.Key)
	}
}

func TestTapHTTPConfigEverySelectorAndLimitHonorsSelectedSource(t *testing.T) {
	for _, source := range []string{"yaml", "environment", "flag"} {
		t.Run(source, func(t *testing.T) {
			v, cmd := tapHTTPConfigFixture(t)
			var yaml strings.Builder
			yaml.WriteString("tap:\n  http:\n")
			for _, item := range []struct{ leaf, flag, value string }{
				{"ports", "http-port", "18080"}, {"host_pattern", "host", "selected.test"}, {"path_pattern", "path", "/selected*"}, {"methods", "method", "get,post"}, {"status_codes", "status", "2xx"},
				{"user_agent_pattern", "user-agent", "Agent*"}, {"content_type_pattern", "content-type", "text/*"}, {"hosts_file", "hosts-file", "hosts.txt"}, {"paths_file", "paths-file", "paths.txt"},
				{"user_agents_file", "user-agents-file", "agents.txt"}, {"content_types_file", "content-types-file", "types.txt"}, {"keywords_file", "keywords-file", "keywords.txt"},
			} {
				s := tapHTTPTextSetting(item.leaf, item.flag, "")
				switch source {
				case "yaml":
					yaml.WriteString("    " + item.leaf + ": '" + item.value + "'\n")
				case "environment":
					t.Setenv(s.Environment, item.value)
				case "flag":
					require.NoError(t, cmd.Flags().Set(item.flag, item.value))
				}
			}
			for _, item := range []struct {
				setting cmdutil.CountSetting
				value   string
			}{
				{tapHTTPBodySizeSetting, "256"}, {tapHTTPBufferBytesSetting, "8388608"}, {tapHTTPMaxSessionsSetting, "8"}, {tapHTTPHeaderBytesSetting, "4096"},
			} {
				s := item.setting
				switch source {
				case "yaml":
					yaml.WriteString("    " + strings.TrimPrefix(s.Key, "tap.http.") + ": " + item.value + "\n")
				case "environment":
					t.Setenv(s.Environment, item.value)
				case "flag":
					require.NoError(t, cmd.Flags().Set(s.Flag, item.value))
				}
			}
			switch source {
			case "yaml":
				yaml.WriteString("    capture_body: true\n")
				tapHTTPReadYAML(t, v, yaml.String())
			case "environment":
				t.Setenv(tapHTTPCaptureBodySetting.Environment, "true")
			case "flag":
				require.NoError(t, cmd.Flags().Set("capture-body", "true"))
			}
			before := v.AllSettings()
			c, err := resolveTapHTTPConfig(v, cmd.Flags())
			require.NoError(t, err)
			require.Equal(t, before, v.AllSettings())
			require.Equal(t, []int{18080}, c.Ports)
			require.Equal(t, http.ContentFilterConfig{HostPatterns: []string{"selected.test"}, URLPatterns: []string{"/selected*"}, Methods: []string{"GET", "POST"}, StatusCodes: []string{"2xx"}, UserAgentPatterns: []string{"Agent*"}, ContentTypePatterns: []string{"text/*"}, CaptureBody: true}, c.Content)
			require.Equal(t, 256, c.MaxBodySize)
			require.Equal(t, 8388608, c.BufferBytes)
			require.Equal(t, 8, c.MaxSessions)
			require.Equal(t, 4096, c.MaxHeaderBytes)
			require.Equal(t, []string{"hosts.txt", "paths.txt", "agents.txt", "types.txt", "keywords.txt"}, []string{c.HostsFile, c.PathsFile, c.UserAgentsFile, c.ContentTypesFile, c.KeywordsFile})
		})
	}
}

func TestTapHTTPUnsupportedHTTPSResolvesBeforeFileIOAndDebug(t *testing.T) {
	for _, leaf := range []string{"tls_keylog", "tls_keylog_pipe"} {
		for _, source := range []string{"file", "environment", "flag"} {
			t.Run(leaf+"/"+source, func(t *testing.T) {
				v, cmd := tapHTTPConfigFixture(t)
				setting := tapHTTPTextSetting(leaf, strings.ReplaceAll(leaf, "_", "-"), "")
				switch source {
				case "file":
					tapHTTPReadYAML(t, v, "tap:\n  http:\n    "+leaf+": /must-not-open/SECRET\n")
				case "environment":
					t.Setenv(setting.Environment, "/must-not-open/SECRET")
				case "flag":
					require.NoError(t, cmd.Flags().Set(setting.Flag, "/must-not-open/SECRET"))
				}
				require.NoError(t, cmd.Flags().Set("hosts-file", "/must-not-open/selector"))
				_, err := resolveTapHTTPConfig(v, cmd.Flags())
				require.ErrorContains(t, err, "unsupported")
				require.NotContains(t, err.Error(), "SECRET")
				require.NoError(t, cmd.Flags().Set(setting.Flag, ""))
				_, err = resolveTapHTTPConfig(v, cmd.Flags())
				require.NoError(t, err, "explicit empty clears lower-priority unsupported setting before any file I/O")
			})
		}
	}
	v, cmd := tapHTTPConfigFixture(t)
	require.NoError(t, cmd.Flags().Set("hosts-file", "/must-not-open/selector"))
	require.NoError(t, cmd.Flags().Set("http-port", "SECRET-invalid"))
	previous, previousCmd := *viper.GetViper(), httpTapCmd
	t.Cleanup(func() { *viper.GetViper(), httpTapCmd = previous, previousCmd })
	*viper.GetViper(), httpTapCmd = *v, cmd
	err := TapCmd.PersistentPreRunE(cmd, nil)
	require.ErrorContains(t, err, tapHTTPPortsSetting.Key)
	require.NotContains(t, err.Error(), "SECRET")
}

func TestTapHTTPCommandSnapshotsAllPatternFilesWithoutGlobalMutation(t *testing.T) {
	v, cmd := tapHTTPConfigFixture(t)
	for _, item := range []struct{ flag, text string }{
		{"hosts-file", "*.example.test"}, {"paths-file", "/selected*"}, {"user-agents-file", "Agent*"}, {"content-types-file", "text/*"}, {"keywords-file", "needle"},
	} {
		p := filepath.Join(t.TempDir(), item.flag)
		require.NoError(t, os.WriteFile(p, []byte(item.text+"\n"), 0600))
		require.NoError(t, cmd.Flags().Set(item.flag, p))
	}
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	*viper.GetViper() = *v
	before := v.AllSettings()
	require.NoError(t, prepareTapHTTPCommand(cmd))
	require.Equal(t, before, v.AllSettings())
	for _, flag := range []string{"hosts-file", "paths-file", "user-agents-file", "content-types-file", "keywords-file"} {
		p, err := cmd.Flags().GetString(flag)
		require.NoError(t, err)
		require.NoError(t, os.Remove(p))
	}
	c, err := tapHTTPCommandConfig(cmd)
	require.NoError(t, err)
	require.Equal(t, []string{"needle"}, c.Content.Keywords)
	filter := http.NewContentFilter(c.Content)
	require.True(t, filter.Match(&types.HTTPMetadata{Host: "api.example.test", Path: "/selected?needle", UserAgent: "Agent1", ContentType: "text/plain"}))
	require.False(t, filter.Match(&types.HTTPMetadata{Host: "other.test", Path: "/selected?needle", UserAgent: "Agent1", ContentType: "text/plain"}))
	for _, text := range []string{"", "# comment\n", "bad/path\n"} {
		path := filepath.Join(t.TempDir(), "invalid")
		require.NoError(t, os.WriteFile(path, []byte(text), 0600))
		_, err = (tapHTTPConfig{HostsFile: path}).loadSelectors()
		require.Error(t, err)
	}
}

func TestTapHTTPIgnoresDottedEnvironment(t *testing.T) {
	v, cmd := tapHTTPConfigFixture(t)
	v.AutomaticEnv()
	tapHTTPReadYAML(t, v, "tap:\n  http:\n    max_body_size: 256\n    max_sessions: 8\n    buffer_bytes: 8388608\n    max_header_bytes: 4096\n")
	for key, value := range map[string]string{
		"TAP.HTTP.PORTS": "28080", "TAP.HTTP.CAPTURE_BODY": "true",
		"TAP.HTTP.MAX_BODY_SIZE": "0", "TAP.HTTP.MAX_SESSIONS": "0", "TAP.HTTP.BUFFER_BYTES": "0", "TAP.HTTP.MAX_HEADER_BYTES": "0",
		"TAP.HTTP.HOST_PATTERN": "ignored.example.test", "TAP.HTTP.KEYWORDS_FILE": "ignored-keywords",
		"TAP.HTTP.TLS_KEYLOG": "ignored-keylog",
	} {
		t.Setenv(key, value)
	}
	c, err := resolveTapHTTPConfig(v, cmd.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{80, 8080, 8000, 3000, 8888}, c.Ports)
	require.False(t, c.CaptureBody)
	require.Empty(t, c.Content.HostPatterns)
	require.Empty(t, c.KeywordsFile)
	require.Equal(t, 256, c.MaxBodySize)
	require.Equal(t, 8, c.MaxSessions)
	require.Equal(t, 8388608, c.BufferBytes)
	require.Equal(t, 4096, c.MaxHeaderBytes)
}
