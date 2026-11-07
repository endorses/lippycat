//go:build tap || all

package tap

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTapEmailBodyRejectsBeforeDebugStoresAndUnsupportedModes(t *testing.T) {
	previous, flags := *viper.GetViper(), emailBodyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; emailBodyFlags = flags })
	for _, yaml := range []string{"capture_body: 1", "capture_body: null", "max_body_size: -1", "max_body_size: 1.5", "capture_body: true\n    protocol: imap", "capture_body: true\n    protocol: pop3", "capture_body: true\n    protocol: all"} {
		viper.Reset()
		emailBodyFlags = pflag.NewFlagSet("body", pflag.ContinueOnError)
		viper.SetConfigType("yaml")
		require.NoError(t, viper.ReadConfig(strings.NewReader("tap:\n  debug_listen: 0.0.0.0:0\n  email:\n    "+yaml+"\n")))
		err := TapCmd.PersistentPreRunE(emailTapCmd, nil)
		require.ErrorContains(t, err, "tap.email.")
		require.NotContains(t, err.Error(), "debug")
		output := filepath.Join(t.TempDir(), "uncreated", "filters.yaml")
		runtime, err := newTapRuntime(processor.Config{FilterFile: output}, "", protocolcatalog.MustLookup("email"), tapRuntimeHooks{})
		require.Nil(t, runtime)
		require.ErrorContains(t, err, "tap.email.")
		require.NoFileExists(t, output)
	}
}

func TestTapEmailExplicitFalsePreservesOmittedPolicyAndOwnsProjection(t *testing.T) {
	previous, flags := *viper.GetViper(), emailBodyFlags
	t.Cleanup(func() { *viper.GetViper() = previous; emailBodyFlags = flags })
	viper.Reset()
	emailBodyFlags = pflag.NewFlagSet("body", pflag.ContinueOnError)
	original := &processor.StructuredLogConfig{IncludeEmailBodyPreview: true, FileMaxSize: 17}
	config := processor.Config{LogConfig: original}
	require.NoError(t, applyTapEmailBody(&config))
	require.Same(t, original, config.LogConfig)
	viper.Set("tap.email.capture_body", false)
	require.NoError(t, applyTapEmailBody(&config))
	require.NotSame(t, original, config.LogConfig)
	require.False(t, config.LogConfig.IncludeEmailBodyPreview)
	require.True(t, original.IncludeEmailBodyPreview)
	require.EqualValues(t, 17, config.LogConfig.FileMaxSize)
}

func TestTapEmailOperationalDiagnosticsExcludeConfiguredContent(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	for _, leaf := range []string{"address_pattern", "sender_pattern", "recipient_pattern", "subject_pattern", "mailbox_pattern", "command_pattern"} {
		viper.Set("email."+leaf, "PRIVATE-"+leaf)
	}
	viper.Set("email.keywords", []string{"PRIVATE-keyword"})
	var output bytes.Buffer
	logger.UseFile(&output)
	t.Cleanup(logger.Enable)
	logEmailTapConfiguration(&tapRuntime{mode: "standalone"}, processor.Config{ListenAddr: "127.0.0.1:0"}, "fixture", "smtp", []uint16{25}, false)
	require.NotContains(t, output.String(), "PRIVATE")
	var record map[string]any
	require.NoError(t, json.Unmarshal(output.Bytes(), &record))
	counts, ok := record["content_filters"].(map[string]any)
	require.True(t, ok)
	require.Len(t, counts, 7)
	for _, value := range counts {
		require.EqualValues(t, 1, value)
	}
}
