//go:build tap || all

package tap

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func tapEmailTestFlags() *pflag.FlagSet {
	f := pflag.NewFlagSet("email", pflag.ContinueOnError)
	for _, item := range []struct{ name, value string }{{"protocol", "all"}, {"smtp-port", "25,587"}, {"imap-port", "143"}, {"pop3-port", "110"}, {"address", ""}, {"sender", ""}, {"recipient", ""}, {"subject", ""}, {"mailbox", ""}, {"command", ""}, {"addresses-file", ""}, {"senders-file", ""}, {"recipients-file", ""}, {"subjects-file", ""}, {"keywords-file", ""}} {
		f.String(item.name, item.value, "")
	}
	f.Bool("capture-body", false, "")
	f.Int("max-body-size", 65536, "")
	return f
}
func tapEmailYAML(t *testing.T, v *viper.Viper, text string) {
	t.Helper()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(text)))
}
func TestTapEmailTypedDefaultsAndProtocolOwnership(t *testing.T) {
	c, err := resolveTapEmailConfig(viper.New(), tapEmailTestFlags())
	require.NoError(t, err)
	require.Equal(t, "all", c.Protocol)
	require.Equal(t, []uint16{25, 587, 143, 110}, c.Ports)
	require.True(t, c.Content.IMAPCommandsOnly)
	require.Equal(t, 65536, c.MaxBodySize)
	require.False(t, c.CaptureBody)
	clone := c.clone()
	clone.Ports[0] = 999
	clone.NativePorts.SMTP[0] = 998
	require.Equal(t, uint16(25), c.Ports[0])
	require.Equal(t, uint16(25), c.NativePorts.SMTP[0])
	stream, err := c.streamProcessorConfig(17)
	require.NoError(t, err)
	require.Equal(t, 17, stream.HunterBuffer.MaxPackets)
	require.Equal(t, email.DefaultMailBufferConfig().MaxBytes, stream.HunterBuffer.MaxBytes)
	stream.ServerPorts[0] = 997
	require.Equal(t, uint16(25), c.Ports[0])
	_, err = c.streamProcessorConfig(0)
	require.Error(t, err)
}
func TestTapEmailConfigPrecedenceAndExplicitClearing(t *testing.T) {
	v := viper.New()
	f := tapEmailTestFlags()
	tapEmailYAML(t, v, "tap:\n  email:\n    protocol: smtp\n    smtp_ports: '2525'\n    sender_pattern: YAML-private\n    capture_body: true\n    max_body_size: 123\n")
	t.Setenv("LIPPYCAT_TAP_EMAIL_SMTP_PORTS", "2587")
	t.Setenv("LIPPYCAT_TAP_EMAIL_SENDER_PATTERN", "ENV-private")
	t.Setenv("LIPPYCAT_TAP_EMAIL_CAPTURE_BODY", "false")
	t.Setenv("LIPPYCAT_TAP_EMAIL_MAX_BODY_SIZE", "0")
	c, err := resolveTapEmailConfig(v, f)
	require.NoError(t, err)
	require.Equal(t, []uint16{2587}, c.Ports)
	require.Equal(t, []string{"ENV-private"}, c.Content.SenderPatterns)
	require.False(t, c.CaptureBody)
	require.Equal(t, 65536, c.MaxBodySize)
	require.NoError(t, f.Set("smtp-port", "2500"))
	require.NoError(t, f.Set("sender", ""))
	require.NoError(t, f.Set("capture-body", "true"))
	require.NoError(t, f.Set("max-body-size", "64"))
	c, err = resolveTapEmailConfig(v, f)
	require.NoError(t, err)
	require.Equal(t, []uint16{2500}, c.Ports)
	require.Empty(t, c.Content.SenderPatterns)
	require.True(t, c.CaptureBody)
	require.Equal(t, 64, c.MaxBodySize)
	require.Equal(t, "YAML-private", v.GetString("tap.email.sender_pattern"), "resolution must not rewrite configuration")
}
func TestTapEmailConfigRefusesUnsupportedAndMalformedSelections(t *testing.T) {
	for _, yaml := range []string{"protocol: bogus", "smtp_ports: 25", "smtp_ports: ''", "smtp_ports: '25,25'", "smtp_ports: '465'", "imap_ports: '993'", "pop3_ports: '995'", "smtp_ports: '143'", "capture_body: 1", "capture_body: null", "max_body_size: -1", "max_body_size: 1.5", "sender_pattern: [private]", "sender_pattern: null", "protocol: pop3\n    command_pattern: RETR", "protocol: smtp\n    mailbox_pattern: INBOX", "protocol: smtp\n    pop3_ports: '110'"} {
		t.Run(yaml, func(t *testing.T) {
			v := viper.New()
			tapEmailYAML(t, v, "tap:\n  email:\n    "+yaml+"\n")
			_, err := resolveTapEmailConfig(v, tapEmailTestFlags())
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private")
		})
	}
	for _, protocol := range []string{"smtp", "imap", "pop3", "all"} {
		f := tapEmailTestFlags()
		require.NoError(t, f.Set("protocol", protocol))
		require.NoError(t, f.Set("capture-body", "true"))
		c, err := resolveTapEmailConfig(viper.New(), f)
		require.NoError(t, err)
		require.True(t, c.CaptureBody)
	}
}
func TestTapEmailPatternSnapshotAndSinglePatternSemantics(t *testing.T) {
	dir := t.TempDir()
	patterns := filepath.Join(dir, "senders")
	require.NoError(t, os.WriteFile(patterns, []byte("# captured once\nfile@example.test\n"), 0600))
	v := viper.New()
	f := tapEmailTestFlags()
	require.NoError(t, f.Set("sender", "literal,comma@example.test"))
	require.NoError(t, f.Set("senders-file", patterns))
	c, err := resolveTapEmailConfig(v, f)
	require.NoError(t, err)
	c, err = c.loadSelectors()
	require.NoError(t, err)
	require.Equal(t, []string{"literal,comma@example.test", "file@example.test"}, c.Content.SenderPatterns)
	require.NoError(t, os.WriteFile(patterns, []byte("replacement@example.test\n"), 0600))
	require.Equal(t, "file@example.test", c.Content.SenderPatterns[1])
	cmd := &cobra.Command{}
	cmd.SetContext(context.WithValue(context.Background(), tapEmailConfigKey{}, c))
	one, err := tapEmailCommandConfig(cmd)
	require.NoError(t, err)
	one.Content.SenderPatterns[0] = "changed"
	two, err := tapEmailCommandConfig(cmd)
	require.NoError(t, err)
	require.Equal(t, "literal,comma@example.test", two.Content.SenderPatterns[0])
	for _, text := range []string{"# empty\n", "invalid\x01pattern\n"} {
		require.NoError(t, os.WriteFile(patterns, []byte(text), 0600))
		_, err = c.loadSelectors()
		require.Error(t, err)
		require.NotContains(t, err.Error(), patterns)
	}
}
func TestTapEmailPreflightRetainsFilesAndRejectsBeforeDebug(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	file := filepath.Join(t.TempDir(), "subjects")
	require.NoError(t, os.WriteFile(file, []byte("*invoice*\n"), 0600))
	tapEmailYAML(t, viper.GetViper(), "tap:\n  email:\n    subjects_file: '"+file+"'\n")
	cmd := &cobra.Command{}
	cmd.Flags().AddFlagSet(tapEmailTestFlags())
	require.NoError(t, prepareTapEmailCommand(cmd))
	require.NoError(t, os.Remove(file))
	c, err := tapEmailCommandConfig(cmd)
	require.NoError(t, err)
	require.Equal(t, []string{"*invoice*"}, c.Content.SubjectPatterns)
	viper.Reset()
	tapEmailYAML(t, viper.GetViper(), "tap:\n  debug_listen: '0.0.0.0:0'\n  email:\n    protocol: pop3\n    command_pattern: RETR\n")
	err = TapCmd.PersistentPreRunE(emailTapCmd, nil)
	require.ErrorContains(t, err, "tap.email.command_pattern")
	require.NotContains(t, err.Error(), "debug")
}

func TestTapEmailScalarValidationPrecedesPatternFileIO(t *testing.T) {
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	viper.Reset()
	tapEmailYAML(t, viper.GetViper(), "tap:\n  email:\n    capture_body: true\n    max_body_size: 1048577\n    subjects_file: /does-not-exist/email-patterns\n")
	cmd := &cobra.Command{}
	cmd.Flags().AddFlagSet(tapEmailTestFlags())
	err := prepareTapEmailCommand(cmd)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "subjects_file")
	require.NotContains(t, err.Error(), "does-not-exist")
}

func TestTapEmailBodyExplicitMembership(t *testing.T) {
	v := viper.New()
	v.SetDefault("tap.email.capture_body", false)
	v.SetDefault("tap.email.max_body_size", 65536)
	c, err := resolveTapEmailConfig(v, tapEmailTestFlags())
	require.NoError(t, err)
	require.False(t, c.BodyCaptureExplicit)
	require.False(t, c.BodySizeExplicit)
	tapEmailYAML(t, v, "tap:\n  email:\n    capture_body: false\n    max_body_size: 0\n")
	c, err = resolveTapEmailConfig(v, tapEmailTestFlags())
	require.NoError(t, err)
	require.True(t, c.BodyCaptureExplicit)
	require.True(t, c.BodySizeExplicit)
	require.False(t, c.CaptureBody)
	require.Equal(t, 65536, c.MaxBodySize)
}

func TestTapEmailLargeNativePreviewWithoutCanonicalSMTP(t *testing.T) {
	for _, protocol := range []string{"imap", "pop3"} {
		t.Run(protocol, func(t *testing.T) {
			v := viper.New()
			tapEmailYAML(t, v, "tap:\n  email:\n    protocol: "+protocol+"\n    capture_body: true\n    max_body_size: 1048577\n")
			config, err := resolveTapEmailConfig(v, tapEmailTestFlags())
			require.NoError(t, err)
			profile, err := config.analysisConfig()
			require.NoError(t, err)
			require.Empty(t, profile.Ports)
			require.False(t, profile.CaptureBody)
			require.Nil(t, profile.Selector)
			native, err := config.streamProcessorConfig(100)
			require.NoError(t, err)
			require.True(t, native.CaptureBody)
			require.Equal(t, 1048577, native.MaxBodySize)
		})
	}
	previous := *viper.GetViper()
	t.Cleanup(func() { *viper.GetViper() = previous })
	for _, protocol := range []string{"smtp", "all"} {
		t.Run(protocol, func(t *testing.T) {
			viper.Reset()
			tapEmailYAML(t, viper.GetViper(), "tap:\n  email:\n    protocol: "+protocol+"\n    capture_body: true\n    max_body_size: 1048577\n    subjects_file: /does-not-exist/email-patterns\n")
			cmd := &cobra.Command{}
			cmd.Flags().AddFlagSet(tapEmailTestFlags())
			err := prepareTapEmailCommand(cmd)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "subjects_file")
			require.NotContains(t, err.Error(), "does-not-exist")
		})
	}
}

func TestTapEmailActualBodySizeFlagRejectsNonDecimal(t *testing.T) {
	flag := emailTapCmd.Flags().Lookup("max-body-size")
	previous, changed := flag.Value.String(), flag.Changed
	t.Cleanup(func() {
		require.NoError(t, flag.Value.Set(previous))
		flag.Changed = changed
	})
	require.Equal(t, "int", flag.Value.Type())
	for _, text := range []string{"0x10", "+1", "-1", "18446744073709551616"} {
		t.Run(text, func(t *testing.T) {
			err := emailTapCmd.ParseFlags([]string{"--max-body-size=" + text})
			require.ErrorContains(t, err, "tap.email.max_body_size")
		})
	}
	require.NoError(t, emailTapCmd.ParseFlags([]string{"--max-body-size=0"}))
	body, err := cmdutil.ResolveEmailBodyWithEnvPrefix(viper.New(), emailTapCmd.Flags(), "tap.email", "LIPPYCAT")
	require.NoError(t, err)
	require.Equal(t, 65536, body.MaxBytes)
}

func TestTapEmailIgnoresDottedEnvironment(t *testing.T) {
	v := viper.New()
	v.AutomaticEnv()
	flags := tapEmailTestFlags()
	tapEmailYAML(t, v, "tap:\n  email:\n    max_body_size: 128\n")
	for key, value := range map[string]string{
		"TAP.EMAIL.PROTOCOL": "imap", "TAP.EMAIL.SMTP_PORTS": "3525", "TAP.EMAIL.IMAP_PORTS": "3143", "TAP.EMAIL.POP3_PORTS": "3110",
		"TAP.EMAIL.CAPTURE_BODY": "true", "TAP.EMAIL.MAX_BODY_SIZE": "0", "TAP.EMAIL.KEYWORDS_FILE": "ignored-keywords",
	} {
		t.Setenv(key, value)
	}
	c, err := resolveTapEmailConfig(v, flags)
	require.NoError(t, err)
	require.Equal(t, "all", c.Protocol)
	require.Equal(t, []uint16{25, 587, 143, 110}, c.Ports)
	require.Equal(t, []uint16{25, 587}, c.NativePorts.SMTP)
	require.Equal(t, []uint16{143}, c.NativePorts.IMAP)
	require.Equal(t, []uint16{110}, c.NativePorts.POP3)
	require.Empty(t, c.KeywordsFile)
	require.False(t, c.CaptureBody)
	require.False(t, c.BodyCaptureExplicit)
	require.True(t, c.BodySizeExplicit)
	require.Equal(t, 128, c.MaxBodySize)
	t.Setenv("LIPPYCAT_TAP_EMAIL_CAPTURE_BODY", "false")
	t.Setenv("LIPPYCAT_TAP_EMAIL_MAX_BODY_SIZE", "0")
	c, err = resolveTapEmailConfig(v, flags)
	require.NoError(t, err)
	require.True(t, c.BodyCaptureExplicit && c.BodySizeExplicit)
	require.False(t, c.CaptureBody)
	require.Equal(t, 65536, c.MaxBodySize)
}
