//go:build hunter || all

package hunt

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func hunterHTTPModeFixture(t *testing.T) (*viper.Viper, *cobra.Command) {
	t.Helper()
	v := viper.New()
	command := &cobra.Command{Use: "http"}
	settings := append([]cmdutil.StringSetting{hunterconfig.HTTPPortsSetting}, hunterHTTPKeylogSettings...)
	for _, pair := range [][2]string{{"host", "host"}, {"path", "path"}, {"method", "method"}, {"status", "status"}, {"keywords", "keywords"}} {
		settings = append(settings, hunterHTTPTextSetting(pair[0], pair[1]))
	}
	for _, setting := range settings {
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
		command.Flags().String(setting.Flag, setting.Default, "")
		require.NoError(t, v.BindPFlag(setting.Key, command.Flags().Lookup(setting.Flag)))
	}

	for _, environment := range []string{hunterconfig.HTTPCaptureBodySetting.Environment, hunterconfig.HTTPMaxBodySizeSetting.Environment} {
		t.Setenv(environment, "")
		require.NoError(t, os.Unsetenv(environment))
	}
	var body bool
	var size int
	cmdutil.RegisterBoolFlag(command.Flags(), &body, hunterconfig.HTTPCaptureBodySetting, "", "")
	cmdutil.RegisterCountFlag(command.Flags(), &size, hunterconfig.HTTPMaxBodySizeSetting, "", "")
	require.NoError(t, v.BindPFlag(hunterconfig.HTTPCaptureBodySetting.Key, command.Flags().Lookup("capture-body")))
	require.NoError(t, v.BindPFlag(hunterconfig.HTTPMaxBodySizeSetting.Key, command.Flags().Lookup("max-body-size")))
	for _, setting := range []cmdutil.CountSetting{hunterconfig.HTTPBufferBytesSetting, hunterconfig.HTTPMaxSessionsSetting, hunterconfig.HTTPMaxHeaderBytesSetting} {
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
		var n int
		cmdutil.RegisterCountFlag(command.Flags(), &n, setting, "", "")
		require.NoError(t, v.BindPFlag(setting.Key, command.Flags().Lookup(setting.Flag)))
	}
	return v, command
}

func readHunterHTTPModeYAML(t *testing.T, v *viper.Viper, text string) {
	t.Helper()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(text)))
}

func TestHunterHTTPModeDefaultsAndExplicitClearingPriority(t *testing.T) {
	for _, setting := range hunterHTTPKeylogSettings {
		t.Run(setting.Flag, func(t *testing.T) {
			v, command := hunterHTTPModeFixture(t)
			v.AutomaticEnv()
			t.Setenv(strings.ToUpper(setting.Key), "/nonexistent/SECRET-unprefixed")
			require.NoError(t, validateHunterHTTPMode(v, command.Flags()))
			leaf := strings.TrimPrefix(setting.Key, "hunter.http.")
			readHunterHTTPModeYAML(t, v, "hunter:\n  http:\n    "+leaf+": /nonexistent/SECRET-file\n")
			err := validateHunterHTTPMode(v, command.Flags())
			require.ErrorContains(t, err, setting.Key+": HTTPS content mode is unsupported")
			require.NotContains(t, err.Error(), "SECRET")

			// An explicitly empty environment value clears the file setting.
			t.Setenv(setting.Environment, "")
			require.NoError(t, validateHunterHTTPMode(v, command.Flags()))
			t.Setenv(setting.Environment, "/nonexistent/SECRET-environment")
			err = validateHunterHTTPMode(v, command.Flags())
			require.ErrorContains(t, err, setting.Key+": HTTPS content mode is unsupported")
			require.NotContains(t, err.Error(), "SECRET")

			// Empty CLI values override both nonempty environment and YAML.
			require.NoError(t, command.Flags().Set(setting.Flag, ""))
			require.NoError(t, validateHunterHTTPMode(v, command.Flags()))
			require.NoError(t, command.Flags().Set(setting.Flag, "/nonexistent/SECRET-flag"))
			err = validateHunterHTTPMode(v, command.Flags())
			require.ErrorContains(t, err, setting.Key+": HTTPS content mode is unsupported")
			require.NotContains(t, err.Error(), "SECRET")
		})
	}
}

func TestHunterHTTPModeRejectsNativeConfigTypesAndMalformedAncestors(t *testing.T) {
	for _, setting := range hunterHTTPKeylogSettings {
		for _, value := range []string{"true", "42", "[]", "{}", "null"} {
			t.Run(setting.Flag+"/"+value, func(t *testing.T) {
				v, command := hunterHTTPModeFixture(t)
				leaf := strings.TrimPrefix(setting.Key, "hunter.http.")
				readHunterHTTPModeYAML(t, v, "hunter:\n  http:\n    "+leaf+": "+value+"\n")
				require.ErrorContains(t, validateHunterHTTPMode(v, command.Flags()), setting.Key+" must be a string")
				// Type validation applies to the selected source only.
				require.NoError(t, command.Flags().Set(setting.Flag, ""))
				require.NoError(t, validateHunterHTTPMode(v, command.Flags()))
			})
		}
	}
	for _, text := range []string{"hunter: false\n", "hunter:\n  http: []\n", "hunter:\n  http: null\n"} {
		v, command := hunterHTTPModeFixture(t)
		readHunterHTTPModeYAML(t, v, text)
		require.ErrorContains(t, validateHunterHTTPMode(v, command.Flags()), "hunter.http.tls_keylog must be a string")
	}
}

func TestHunterHTTPModeRejectsNULFromSelectedFlag(t *testing.T) {
	for _, setting := range hunterHTTPKeylogSettings {
		t.Run(setting.Flag, func(t *testing.T) {
			v, command := hunterHTTPModeFixture(t)
			require.NoError(t, command.Flags().Set(setting.Flag, "SECRET\x00path"))
			err := validateHunterHTTPMode(v, command.Flags())
			require.ErrorContains(t, err, setting.Key+" must be a string")
			require.NotContains(t, err.Error(), "SECRET")
		})
	}
}

func TestRunHTTPHuntRejectsKeylogBeforeRuntimeOrGlobalConfigMutation(t *testing.T) {
	for _, setting := range hunterHTTPKeylogSettings {
		for _, source := range []string{"flag", "environment", "yaml"} {
			t.Run(setting.Flag+"/"+source, func(t *testing.T) {
				v, command := hunterHTTPModeFixture(t)
				path := filepath.Join(t.TempDir(), "missing", "SECRET-keylog")
				switch source {
				case "flag":
					require.NoError(t, command.Flags().Set(setting.Flag, path))
				case "environment":
					t.Setenv(setting.Environment, path)
				case "yaml":
					leaf := strings.TrimPrefix(setting.Key, "hunter.http.")
					readHunterHTTPModeYAML(t, v, "hunter:\n  http:\n    "+leaf+": "+path+"\n")
				}
				previous := *viper.GetViper()
				t.Cleanup(func() { *viper.GetViper() = previous })
				*viper.GetViper() = *v
				before := viper.AllSettings()
				// No processor or security settings are supplied. A nonexistent
				// file/pipe must produce a capability error before path validation,
				// capture or processor connection setup, without publishing globals.
				err := runHTTPHunt(command, nil)
				require.ErrorContains(t, err, setting.Key+": HTTPS content mode is unsupported")
				require.NotContains(t, err.Error(), "SECRET")
				require.Equal(t, before, viper.AllSettings())
			})
		}
	}
}

func TestHunterHTTPPreRunRejectsKeylogBeforeDebugSetup(t *testing.T) {
	v, command := hunterHTTPModeFixture(t)
	previous, previousCommand := *viper.GetViper(), httpHuntCmd
	t.Cleanup(func() { *viper.GetViper(), httpHuntCmd = previous, previousCommand })
	*viper.GetViper(), httpHuntCmd = *v, command
	require.NoError(t, command.Flags().Set("tls-keylog-pipe", "/nonexistent/SECRET-pipe"))
	viper.Set("hunter.debug_listen", "0.0.0.0:0")
	err := HuntCmd.PersistentPreRunE(command, nil)
	require.ErrorContains(t, err, "hunter.http.tls_keylog_pipe: HTTPS content mode is unsupported")
	require.NotContains(t, err.Error(), "SECRET")
	require.NotContains(t, err.Error(), "debug")
}

func TestHunterHTTPConfigDefaultsAndSelectedFilters(t *testing.T) {
	v, command := hunterHTTPModeFixture(t)
	v.AutomaticEnv()
	for _, key := range []string{"HOST", "PATH", "METHOD", "STATUS", "KEYWORDS"} {
		t.Setenv("HUNTER.HTTP."+key, ",invalid")
	}
	config, err := resolveHunterHTTPConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{80, 8080, 8000, 3000, 8888}, config.Ports)
	require.False(t, config.CaptureBody)
	require.Equal(t, 65536, config.MaxBodySize)
	require.Equal(t, 64<<20, config.BufferBytes)
	require.Equal(t, http.DefaultMaxHeaderBytes, config.MaxHeaderBytes)
	readHunterHTTPModeYAML(t, v, "hunter:\n  http:\n    ports: '18080,18081'\n    host: '*.example.test'\n    path: '/api/*'\n    method: 'post,PUT'\n    status: '4xx,500-503'\n    keywords: 'secret'\n    max_body_size: 32\n")
	config, err = resolveHunterHTTPConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{18080, 18081}, config.Ports)
	require.Equal(t, []string{"POST", "PUT"}, config.Content.Methods)
	require.False(t, config.CaptureBody, "keywords must not opt in to body capture")
	require.Equal(t, 32, config.MaxBodySize)
	filter := http.NewContentFilter(config.Content)
	require.False(t, filter.Match(&types.HTTPMetadata{Type: "request", Host: "api.example.test", Path: "/api/secret", Method: "POST"}), "positive status requires response evidence")
	require.True(t, filter.Match(&types.HTTPMetadata{Type: "response", StatusCode: 500, Host: "api.example.test", Path: "/api/secret", Method: "POST"}))
	require.False(t, filter.Match(&types.HTTPMetadata{Type: "request", Host: "other.test", Path: "/api/secret", Method: "POST"}))
	require.False(t, filter.Match(&types.HTTPMetadata{Type: "request", Host: "api.example.test", Path: "/api/secret", Method: "GET"}))
	require.Equal(t, "tcp and (port 18080 or port 18081)", http.NewFilterBuilder().Build(http.FilterConfig{Ports: config.Ports}))
	config.Content.HostPatterns[0] = "changed"
	again, err := resolveHunterHTTPConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []string{"*.example.test"}, again.Content.HostPatterns)
}

func TestHunterHTTPConfigSourcePrecedenceAndEmptySelectors(t *testing.T) {
	v, command := hunterHTTPModeFixture(t)
	readHunterHTTPModeYAML(t, v, "hunter:\n  http:\n    ports: '18080'\n    host: 'yaml*'\n    path: '/yaml/*'\n    method: POST\n    status: 4xx\n    keywords: yaml\n    capture_body: true\n    max_body_size: 32\n    buffer_bytes: 33554432\n    max_header_bytes: 2048\n")
	config, err := resolveHunterHTTPConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, 32<<20, config.BufferBytes)
	require.Equal(t, 2048, config.MaxHeaderBytes)
	for _, pair := range [][2]string{{"PORTS", "18081"}, {"HOST", "env*"}, {"PATH", "/env/*"}, {"METHOD", "PUT"}, {"STATUS", "500-599"}, {"KEYWORDS", "environment"}, {"CAPTURE_BODY", "false"}, {"MAX_BODY_SIZE", "64"}, {"BUFFER_BYTES", "67108864"}, {"MAX_HEADER_BYTES", "4096"}} {
		t.Setenv("LIPPYCAT_HUNTER_HTTP_"+pair[0], pair[1])
	}
	config, err = resolveHunterHTTPConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{18081}, config.Ports)
	require.Equal(t, []string{"env*"}, config.Content.HostPatterns)
	require.Equal(t, []string{"/env/*"}, config.Content.URLPatterns)
	require.Equal(t, []string{"PUT"}, config.Content.Methods)
	require.Equal(t, []string{"500-599"}, config.Content.StatusCodes)
	require.Equal(t, []string{"environment"}, config.Content.Keywords)
	require.False(t, config.CaptureBody)
	require.Equal(t, 64, config.MaxBodySize)
	require.Equal(t, 64<<20, config.BufferBytes)
	require.Equal(t, 4096, config.MaxHeaderBytes)
	for _, pair := range [][2]string{{"http-port", "18082"}, {"host", ""}, {"path", ""}, {"method", ""}, {"status", ""}, {"keywords", ""}, {"capture-body", "true"}, {"max-body-size", "96"}, {"http-buffer-bytes", "8388608"}, {"http-max-header-bytes", "8192"}} {
		require.NoError(t, command.Flags().Set(pair[0], pair[1]))
	}
	config, err = resolveHunterHTTPConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []int{18082}, config.Ports)
	require.Empty(t, config.Content.HostPatterns)
	require.Empty(t, config.Content.URLPatterns)
	require.Empty(t, config.Content.Methods)
	require.Empty(t, config.Content.StatusCodes)
	require.Empty(t, config.Content.Keywords)
	require.True(t, config.CaptureBody)
	require.Equal(t, 96, config.MaxBodySize)
	require.Equal(t, 8<<20, config.BufferBytes)
	require.Equal(t, 8192, config.MaxHeaderBytes)
}

func TestHunterHTTPConfigRejectsMalformedValuesBeforeRuntime(t *testing.T) {
	for _, test := range []struct{ key, raw string }{
		{"ports", "true"}, {"ports", "'80,,81'"}, {"ports", "'80,80'"}, {"ports", "'0'"}, {"ports", "'65536'"}, {"ports", "''"},
		{"host", "[]"}, {"path", "'one,,two'"}, {"method", "'BAD METHOD'"}, {"status", "'SECRET'"}, {"status", "'599-500'"}, {"status", "'6xx'"}, {"keywords", "false"},
		{"capture_body", "'yes'"}, {"capture_body", "1"}, {"max_body_size", "0"}, {"max_body_size", "-1"}, {"max_body_size", "1.5"}, {"max_body_size", "true"}, {"max_body_size", "null"},
	} {
		t.Run(test.key+"/"+test.raw, func(t *testing.T) {
			v, command := hunterHTTPModeFixture(t)
			readHunterHTTPModeYAML(t, v, "hunter:\n  http:\n    "+test.key+": "+test.raw+"\n")
			previous, previousCommand := *viper.GetViper(), httpHuntCmd
			t.Cleanup(func() { *viper.GetViper(), httpHuntCmd = previous, previousCommand })
			*viper.GetViper(), httpHuntCmd = *v, command
			viper.Set("hunter.debug_listen", "0.0.0.0:0")
			err := HuntCmd.PersistentPreRunE(command, nil)
			require.ErrorContains(t, err, "hunter.http."+test.key)
			require.NotContains(t, err.Error(), "SECRET")
			require.NotContains(t, err.Error(), "debug")
		})
	}
}

func TestHunterHTTPConfigAppliesBodyPolicyAndPortSelection(t *testing.T) {
	v, command := hunterHTTPModeFixture(t)
	readHunterHTTPModeYAML(t, v, "hunter:\n  http:\n    ports: '18080'\n    keywords: secret\n    capture_body: true\n    max_body_size: 12\n")
	config, err := resolveHunterHTTPConfig(v, command.Flags())
	require.NoError(t, err)
	processorConfig := config.processorConfig()
	require.Equal(t, []int{18080}, processorConfig.Ports)
	require.True(t, processorConfig.CaptureBody)
	require.Equal(t, 12, processorConfig.MaxBodySize)
	require.True(t, processorConfig.ContentFilter.Match(&types.HTTPMetadata{BodyPreview: "SECRET"}))
	require.NoError(t, command.Flags().Set("capture-body", "false"))
	config, err = resolveHunterHTTPConfig(v, command.Flags())
	require.NoError(t, err)
	processorConfig = config.processorConfig()
	require.False(t, processorConfig.CaptureBody)
	require.False(t, processorConfig.ContentFilter.Match(&types.HTTPMetadata{BodyPreview: "SECRET"}))
}

func TestHTTPHunterRetentionSettingsValidateBeforeResources(t *testing.T) {
	for _, setting := range []cmdutil.CountSetting{hunterconfig.HTTPBufferBytesSetting, hunterconfig.HTTPMaxSessionsSetting, hunterconfig.HTTPMaxHeaderBytesSetting} {
		t.Run(setting.Flag, func(t *testing.T) {
			v, command := hunterHTTPModeFixture(t)
			readHunterHTTPModeYAML(t, v, "hunter:\n  http:\n    "+strings.TrimPrefix(setting.Key, "hunter.http.")+": -1\n")
			_, err := resolveHunterHTTPConfig(v, command.Flags())
			require.ErrorContains(t, err, setting.Key)
			t.Setenv(setting.Environment, "8")
			c, err := resolveHunterHTTPConfig(v, command.Flags())
			require.NoError(t, err)
			_ = c
			require.NoError(t, command.Flags().Set(setting.Flag, "0"))
			_, err = resolveHunterHTTPConfig(v, command.Flags())
			require.ErrorContains(t, err, setting.Key)
		})
	}
	v, command := hunterHTTPModeFixture(t)
	c, err := resolveHunterHTTPConfig(v, command.Flags())
	require.NoError(t, err)
	cfg, err := c.PacketProcessorConfig(16)
	require.NoError(t, err)
	require.EqualValues(t, 64<<20, cfg.Buffer.MaxBytes)
	require.Equal(t, 16, cfg.Buffer.MaxPackets)
	require.Greater(t, cfg.FramingBytes, 0)
	c.BufferBytes = cfg.FramingBytes
	_, err = c.PacketProcessorConfig(16)
	require.ErrorContains(t, err, "buffer_bytes")
}

func TestHTTPHunterRejectsInvalidLocalCanonicalSelectors(t *testing.T) {
	for _, pair := range [][2]string{{"host", "bad:port"}, {"path", "https://example.test/private"}, {"path", "/bad%XY"}} {
		v, command := hunterHTTPModeFixture(t)
		require.NoError(t, command.Flags().Set(pair[0], pair[1]))
		_, err := resolveHunterHTTPConfig(v, command.Flags())
		require.Error(t, err)
	}
}

func TestHTTPHunterFramingBudgetRejectedDuringEarlyModeValidation(t *testing.T) {
	v, command := hunterHTTPModeFixture(t)
	require.NoError(t, command.Flags().Set(hunterconfig.HTTPBufferBytesSetting.Flag, "8"))
	require.ErrorContains(t, validateHunterHTTPMode(v, command.Flags()), "buffer_bytes")
}

func TestHTTPHunterFixedWorkspaceBoundaryDuringEarlyModeValidation(t *testing.T) {
	v, command := hunterHTTPModeFixture(t)
	require.NoError(t, command.Flags().Set(hunterconfig.HTTPPortsSetting.Flag, "8000,8080,9090"))
	config, err := resolveHunterHTTPConfig(v, command.Flags())
	require.NoError(t, err)
	cfg, err := config.PacketProcessorConfig(1)
	require.NoError(t, err)
	floor := http.HTTPHunterProcessorFixedReservation(cfg) + uint64(cfg.FramingBytes)
	require.NoError(t, command.Flags().Set(hunterconfig.HTTPBufferBytesSetting.Flag, strconv.FormatUint(floor, 10)))
	require.ErrorContains(t, validateHunterHTTPMode(v, command.Flags()), "hunter HTTP retention: HTTP byte allowance must exceed fixed workspace and framing reservation "+strconv.FormatUint(floor, 10))
	require.NoError(t, command.Flags().Set(hunterconfig.HTTPBufferBytesSetting.Flag, strconv.FormatUint(floor+1, 10)))
	require.NoError(t, validateHunterHTTPMode(v, command.Flags()))
}

func TestHTTPHunterPacketFactorySharesLiveIngressClock(t *testing.T) {
	v, command := hunterHTTPModeFixture(t)
	config, err := resolveHunterHTTPConfig(v, command.Flags())
	require.NoError(t, err)
	packets := hunter.Config{ForwardMode: "packets", BufferSize: 16}
	require.NoError(t, config.applyForwardingConfig(&packets))
	base := time.Unix(1000, 0)
	var elapsed atomic.Int64
	h := liveProtocolPassHunter(t, func() time.Time { return base.Add(time.Duration(elapsed.Load())) })
	processor, err := packets.HTTPPacketProcessorFactory(t.Context(), h)
	require.NoError(t, err)
	t.Cleanup(processor.Close)
	info := retirementTCPPacket(t, 1, []byte("GET / HTTP/1.1\r\nHo"))
	info.Packet.Metadata().Timestamp = base.Add(24 * time.Hour)
	info.Packet.Metadata().Length = len(info.Packet.Data())
	info.Packet.Metadata().CaptureLength = len(info.Packet.Data())
	elapsed.Store(int64(time.Minute))
	processor.ProcessPacket(info)
	elapsed.Store(0)
	require.Equal(t, base.Add(time.Minute), h.CaptureProtocolClock().Now())
}

func TestHTTPHunterMapsConfiguredEventRetentionAndRawProcessor(t *testing.T) {
	v, command := hunterHTTPModeFixture(t)
	c, err := resolveHunterHTTPConfig(v, command.Flags())
	require.NoError(t, err)
	packets := hunter.Config{ForwardMode: "packets", BufferSize: 16}
	require.NoError(t, c.applyForwardingConfig(&packets))
	require.NotNil(t, packets.HTTPPacketProcessorFactory)
	require.Nil(t, packets.HTTPEvents)
	events := hunter.Config{ForwardMode: "events", BufferSize: 16}
	require.NoError(t, c.applyForwardingConfig(&events))
	require.Nil(t, events.HTTPPacketProcessorFactory)
	require.NotNil(t, events.HTTPEvents)
	require.EqualValues(t, 64<<20, events.HTTPEvents.MaxRetainedBytes)
	require.Equal(t, c.MaxSessions, events.HTTPEvents.MaxSessions)
	require.Equal(t, c.MaxHeaderBytes, events.HTTPEvents.MaxHeaderBytes)
	require.Equal(t, c.MaxBodySize, events.HTTPEvents.MaxBodySize)
	require.Equal(t, c.Content, events.HTTPEvents.Content)
	require.Equal(t, []uint16{80, 8080, 8000, 3000, 8888}, events.HTTPEvents.Ports)
	events.EventFallbackToPackets = true
	require.ErrorContains(t, c.applyForwardingConfig(&events), "fallback")
}

func TestHTTPHunterEventValidationPrecedesRuntimeResources(t *testing.T) {
	for _, tc := range []struct {
		name  string
		key   string
		value any
	}{
		{"tiny aggregate", "hunter.http.buffer_bytes", 8},
		{"large header", "hunter.http.max_header_bytes", 2 << 20},
		{"large body preview", "hunter.http.max_body_size", 2 << 20},
		{"raw fallback", "hunter.events.fallback_to_packets", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, command := hunterHTTPModeFixture(t)
			v.Set("hunter.forward_mode", "EVENTS")
			v.Set(tc.key, tc.value)
			require.Error(t, validateHunterHTTPMode(v, command.Flags()))
		})
	}
	v, command := hunterHTTPModeFixture(t)
	v.Set("hunter.forward_mode", "events")
	require.NoError(t, validateHunterHTTPMode(v, command.Flags()))
	t.Setenv(hunterForwardModeSetting.Environment, "packets")
	require.NoError(t, command.Flags().Set("max-body-size", "2097152"))
	require.NoError(t, validateHunterHTTPMode(v, command.Flags()), "packet-mode preview is not silently constrained to the event framing envelope")
}
