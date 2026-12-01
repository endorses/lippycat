package hunterconfig

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func emailResourcesFixture(t *testing.T) (*viper.Viper, *pflag.FlagSet) {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	flags := pflag.NewFlagSet("email", pflag.ContinueOnError)
	unset := func(environment string) {
		t.Setenv(environment, "")
		require.NoError(t, os.Unsetenv(environment))
	}
	for _, s := range []cmdutil.StringSetting{EmailProtocolSetting, EmailSMTPPortsSetting, EmailIMAPPortsSetting, EmailPOP3PortsSetting} {
		unset(s.Environment)
		flags.String(s.Flag, s.Default, "")
		require.NoError(t, v.BindPFlag(s.Key, flags.Lookup(s.Flag)))
	}
	unset(EmailCaptureBodySetting.Environment)
	unset(EmailMaxBodySizeSetting.Environment)
	var captureBody bool
	var maxBodySize int
	cmdutil.RegisterBoolFlag(flags, &captureBody, EmailCaptureBodySetting, "", "")
	cmdutil.RegisterCountFlag(flags, &maxBodySize, EmailMaxBodySizeSetting, "", "")
	require.NoError(t, v.BindPFlag(EmailCaptureBodySetting.Key, flags.Lookup(EmailCaptureBodySetting.Flag)))
	require.NoError(t, v.BindPFlag(EmailMaxBodySizeSetting.Key, flags.Lookup(EmailMaxBodySizeSetting.Flag)))
	return v, flags
}

func TestResolveEmailResourcesDefaultAndInactivePorts(t *testing.T) {
	v, flags := emailResourcesFixture(t)
	r, err := ResolveEmailResources(v, flags)
	require.NoError(t, err)
	require.Equal(t, "smtp", r.Protocol)
	require.True(t, r.ProtocolActive("smtp"))
	require.False(t, r.ProtocolActive("imap"))
	require.False(t, r.ProtocolActive("pop3"))
	require.Equal(t, []uint16{25, 587}, r.Ports)
	require.Equal(t, r.Ports, r.SMTPPorts)
	require.Equal(t, []uint16{143}, r.IMAPPorts)
	require.Equal(t, []uint16{110}, r.POP3Ports)
	require.False(t, r.CaptureBody)
	require.Equal(t, 65536, r.MaxBodySize)
	require.Len(t, r.Sources, 6)
	for _, source := range r.Sources {
		require.Equal(t, cmdutil.SourceDefault, source)
	}

	require.NoError(t, flags.Set(EmailProtocolSetting.Flag, "imap"))
	r, err = ResolveEmailResources(v, flags)
	require.NoError(t, err)
	require.Equal(t, []uint16{143}, r.Ports)
	require.Equal(t, []uint16{25, 587}, r.SMTPPorts)
	require.Equal(t, cmdutil.SourceFlag, r.Sources[EmailProtocolSetting.Key])
	require.Equal(t, cmdutil.SourceDefault, r.Sources[EmailSMTPPortsSetting.Key])
}

func TestResolveEmailResourcesPreservesPrecedenceAndPortOrder(t *testing.T) {
	v, flags := emailResourcesFixture(t)
	require.NoError(t, v.ReadConfig(strings.NewReader(`hunter:
  email:
    protocol: all
    smtp_ports: '2525, 1587'
    pop3_ports: [invalid-lower-precedence]
    imap_ports: '1143'
    capture_body: false
    max_body_size: 128
    subject: [selector-outside-resource-scope]
`)))
	t.Setenv(EmailPOP3PortsSetting.Environment, "1110,2110")
	t.Setenv(EmailCaptureBodySetting.Environment, "true")
	t.Setenv(EmailMaxBodySizeSetting.Environment, "invalid-lower-precedence")
	require.NoError(t, flags.Set(EmailMaxBodySizeSetting.Flag, "256"))
	r, err := ResolveEmailResources(v, flags)
	require.NoError(t, err)
	require.Equal(t, "all", r.Protocol)
	require.Equal(t, []uint16{2525, 1587, 1110, 2110, 1143}, r.Ports)
	require.True(t, r.CaptureBody)
	require.Equal(t, 256, r.MaxBodySize)
	require.Equal(t, map[string]cmdutil.SettingSource{
		EmailProtocolSetting.Key:    cmdutil.SourceViper,
		EmailSMTPPortsSetting.Key:   cmdutil.SourceViper,
		EmailPOP3PortsSetting.Key:   cmdutil.SourceEnvironment,
		EmailIMAPPortsSetting.Key:   cmdutil.SourceViper,
		EmailCaptureBodySetting.Key: cmdutil.SourceEnvironment,
		EmailMaxBodySizeSetting.Key: cmdutil.SourceFlag,
	}, r.Sources)
}

func TestResolveEmailResourcesRejectsUnsupportedAndInvalidPorts(t *testing.T) {
	t.Run("unchanged value explicitly selected for inactive protocol", func(t *testing.T) {
		v, flags := emailResourcesFixture(t)
		require.NoError(t, flags.Set(EmailIMAPPortsSetting.Flag, EmailIMAPPortsSetting.Default))
		_, err := ResolveEmailResources(v, flags)
		require.ErrorContains(t, err, EmailIMAPPortsSetting.Key+" is unsupported")
	})
	t.Run("explicit empty environment for inactive protocol", func(t *testing.T) {
		v, flags := emailResourcesFixture(t)
		t.Setenv(EmailPOP3PortsSetting.Environment, "")
		_, err := ResolveEmailResources(v, flags)
		require.ErrorContains(t, err, EmailPOP3PortsSetting.Key+" is unsupported")
	})
	t.Run("selected file null for inactive protocol", func(t *testing.T) {
		v, flags := emailResourcesFixture(t)
		file := filepath.Join(t.TempDir(), "config.yaml")
		require.NoError(t, os.WriteFile(file, []byte("hunter:\n  email:\n    imap_ports: null\n"), 0600))
		require.NoError(t, cmdutil.LoadConfigFile(v, file))
		_, err := ResolveEmailResources(v, flags)
		require.ErrorContains(t, err, EmailIMAPPortsSetting.Key+" is unsupported")
	})
	t.Run("combined port collision", func(t *testing.T) {
		v, flags := emailResourcesFixture(t)
		require.NoError(t, flags.Set(EmailProtocolSetting.Flag, "all"))
		require.NoError(t, flags.Set(EmailPOP3PortsSetting.Flag, "25"))
		_, err := ResolveEmailResources(v, flags)
		require.ErrorContains(t, err, "distinct across protocols")
	})
	t.Run("typed redacted rejection", func(t *testing.T) {
		v, flags := emailResourcesFixture(t)
		require.NoError(t, v.ReadConfig(strings.NewReader("hunter:\n  email:\n    smtp_ports: [sensitive-token]\n")))
		_, err := ResolveEmailResources(v, flags)
		require.ErrorContains(t, err, EmailSMTPPortsSetting.Key+" must be a string")
		require.NotContains(t, err.Error(), "sensitive-token")
	})
}
