//go:build hunter || all

package hunt

import (
	"os"
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func hunterEmailFixture(t *testing.T) (*viper.Viper, *cobra.Command) {
	t.Helper()
	v := viper.New()
	command := &cobra.Command{Use: "email"}
	flags := command.Flags()
	settings := []cmdutil.StringSetting{hunterconfig.EmailProtocolSetting, hunterconfig.EmailSMTPPortsSetting, hunterconfig.EmailPOP3PortsSetting, hunterconfig.EmailIMAPPortsSetting, hunterForwardModeSetting}
	for _, pair := range [][2]string{{"sender", "sender"}, {"recipient", "recipient"}, {"subject", "subject"}, {"keywords", "keywords"}, {"mailbox", "mailbox"}, {"command", "command"}} {
		setting := hunterEmailTextSetting(pair[0], pair[1])
		if pair[0] == "imap_ports" {
			setting.Default = "143,993"
		}
		if pair[0] == "pop3_ports" {
			setting.Default = "110,995"
		}
		settings = append(settings, setting)
	}
	for _, setting := range settings {
		t.Setenv(setting.Environment, "")
		require.NoError(t, os.Unsetenv(setting.Environment))
		flags.String(setting.Flag, setting.Default, "")
		require.NoError(t, v.BindPFlag(setting.Key, flags.Lookup(setting.Flag)))
	}
	for _, environment := range []string{hunterconfig.EmailCaptureBodySetting.Environment, hunterconfig.EmailMaxBodySizeSetting.Environment} {
		t.Setenv(environment, "")
		require.NoError(t, os.Unsetenv(environment))
	}
	var body bool
	var size int
	cmdutil.RegisterBoolFlag(flags, &body, hunterconfig.EmailCaptureBodySetting, "", "")
	cmdutil.RegisterCountFlag(flags, &size, hunterconfig.EmailMaxBodySizeSetting, "", "")
	require.NoError(t, v.BindPFlag(hunterconfig.EmailCaptureBodySetting.Key, flags.Lookup("capture-body")))
	require.NoError(t, v.BindPFlag(hunterconfig.EmailMaxBodySizeSetting.Key, flags.Lookup("max-body-size")))
	return v, command
}

func readHunterEmailYAML(t *testing.T, v *viper.Viper, text string) {
	t.Helper()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(text)))
}

func TestHunterEmailResolvedSMTPSelectionAndBodyOptIn(t *testing.T) {
	v, command := hunterEmailFixture(t)
	config, err := resolveHunterEmailConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, "smtp", config.Protocol)
	require.Equal(t, []uint16{25, 587}, config.Ports)
	require.False(t, config.CaptureBody)
	readHunterEmailYAML(t, v, "hunter:\n  email:\n    smtp_ports: '2525,1587'\n    sender: '*@example.test'\n    subject: 'selected*'\n    keywords: 'secret'\n    max_body_size: 128\n")
	config, err = resolveHunterEmailConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []uint16{2525, 1587}, config.Ports)
	require.Equal(t, 128, config.MaxBodySize)
	require.False(t, config.CaptureBody, "keywords must not enable body capture")
	filter := email.NewContentFilter(config.Content)
	require.True(t, filter.Match(&types.EmailMetadata{MailFrom: "one@example.test", Subject: "selected secret"}))
	require.False(t, filter.Match(&types.EmailMetadata{MailFrom: "other@else.test", Subject: "selected secret"}))
	require.False(t, filter.Match(&types.EmailMetadata{MailFrom: "one@example.test", Subject: "selected ordinary"}))
	bpf := email.NewFilterBuilder().Build(email.FilterConfig{Ports: config.Ports, Protocol: config.Protocol})
	require.Equal(t, "tcp and (port 2525 or port 1587)", bpf)
}

func TestHunterEmailSettingsRespectExplicitSourcePriority(t *testing.T) {
	v, command := hunterEmailFixture(t)
	readHunterEmailYAML(t, v, "hunter:\n  email:\n    protocol: imap\n    smtp_ports: '25'\n    subject: 'file*'\n    capture_body: true\n    max_body_size: 32\n")
	t.Setenv(hunterconfig.EmailProtocolSetting.Environment, "smtp")
	t.Setenv(hunterconfig.EmailSMTPPortsSetting.Environment, "2525")
	t.Setenv("LIPPYCAT_HUNTER_EMAIL_SUBJECT", "environment*")
	t.Setenv(hunterconfig.EmailCaptureBodySetting.Environment, "false")
	t.Setenv(hunterconfig.EmailMaxBodySizeSetting.Environment, "64")
	config, err := resolveHunterEmailConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []uint16{2525}, config.Ports)
	require.Equal(t, []string{"environment*"}, config.Content.SubjectPatterns)
	require.False(t, config.CaptureBody)
	require.Equal(t, 64, config.MaxBodySize)
	for key, value := range map[string]string{"protocol": "smtp", "smtp-port": "1587", "subject": "cli*", "capture-body": "true", "max-body-size": "96"} {
		require.NoError(t, command.Flags().Set(key, value))
	}
	t.Setenv(hunterconfig.EmailProtocolSetting.Environment, "SECRET")
	t.Setenv(hunterconfig.EmailSMTPPortsSetting.Environment, "SECRET")
	t.Setenv(hunterconfig.EmailCaptureBodySetting.Environment, "SECRET")
	t.Setenv(hunterconfig.EmailMaxBodySizeSetting.Environment, "SECRET")
	config, err = resolveHunterEmailConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []uint16{1587}, config.Ports)
	require.Equal(t, []string{"cli*"}, config.Content.SubjectPatterns)
	require.True(t, config.CaptureBody)
	require.Equal(t, 96, config.MaxBodySize)
}

func TestHunterEmailIgnoresUnprefixedEnvironment(t *testing.T) {
	v, command := hunterEmailFixture(t)
	v.AutomaticEnv()
	readHunterEmailYAML(t, v, "hunter:\n  email:\n    protocol: all\n    sender: '*@file.test'\n")
	t.Setenv("HUNTER.EMAIL.PROTOCOL", "invalid")
	t.Setenv("HUNTER.EMAIL.SMTP_PORTS", "invalid")
	t.Setenv("HUNTER.EMAIL.IMAP_PORTS", "invalid")
	t.Setenv("HUNTER.EMAIL.POP3_PORTS", "invalid")
	t.Setenv("HUNTER.EMAIL.CAPTURE_BODY", "true")
	t.Setenv("HUNTER.EMAIL.MAX_BODY_SIZE", "1")
	t.Setenv("HUNTER.EMAIL.SENDER", "*@unprefixed.test")
	config, err := resolveHunterEmailConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []uint16{25, 587, 110, 143}, config.Ports)
	require.Equal(t, []string{"*@file.test"}, config.Content.SenderPatterns)
	require.False(t, config.CaptureBody)
	require.Equal(t, 65536, config.MaxBodySize)

	t.Setenv("LIPPYCAT_HUNTER_EMAIL_SENDER", "*@canonical.test")
	config, err = resolveHunterEmailConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []string{"*@canonical.test"}, config.Content.SenderPatterns)
}

func TestHunterEmailRejectsInvalidSelectedSettings(t *testing.T) {
	for _, test := range []struct{ key, raw string }{
		{"protocol", "''"}, {"protocol", "[smtp]"}, {"smtp_ports", "''"},
		{"smtp_ports", "'25,,587'"}, {"smtp_ports", "'25,25'"}, {"smtp_ports", "'+25'"},
		{"smtp_ports", "'0'"}, {"smtp_ports", "'65536'"}, {"smtp_ports", "[25, 587]"},
		{"smtp_ports", "'465'"}, {"smtp_ports", "'25,993'"}, {"smtp_ports", "'995'"},
		{"max_body_size", "0"}, {"max_body_size", "-1"}, {"max_body_size", "1.5"},
		{"max_body_size", "2147483648"}, {"max_body_size", "true"}, {"max_body_size", "null"},
		{"capture_body", "1"}, {"capture_body", "'SECRET'"},
		{"subject", "'one,,two'"}, {"sender", "false"}, {"keywords", "[SECRET]"},
		{"mailbox", "''"}, {"command", "'RETR'"}, {"imap_ports", "'143'"}, {"pop3_ports", "'110'"},
	} {
		t.Run(test.key+"/"+test.raw, func(t *testing.T) {
			v, command := hunterEmailFixture(t)
			readHunterEmailYAML(t, v, "hunter:\n  email:\n    "+test.key+": "+test.raw+"\n")
			_, err := resolveHunterEmailConfig(v, command.Flags())
			require.ErrorContains(t, err, "hunter.email."+test.key)
			require.NotContains(t, err.Error(), "SECRET")
		})
	}
}

func TestRunEmailHuntRejectsUnsupportedModesBeforeRuntime(t *testing.T) {
	for _, protocol := range []string{"SECRET", ""} {
		t.Run(protocol, func(t *testing.T) {
			v, command := hunterEmailFixture(t)
			previous := *viper.GetViper()
			t.Cleanup(func() { *viper.GetViper() = previous })
			*viper.GetViper() = *v
			require.NoError(t, command.Flags().Set("protocol", protocol))
			// No processor or security settings are supplied. The capability error
			// must win before runtime configuration, capture or processor dialing.
			err := runEmailHunt(command, nil)
			require.ErrorContains(t, err, "hunter.email.protocol supports only smtp")
			require.NotContains(t, err.Error(), "SECRET")
		})
	}
}

func TestHunterEmailPreRunRejectsUnsupportedModeBeforeDebugSetup(t *testing.T) {
	v, command := hunterEmailFixture(t)
	previous, previousCommand := *viper.GetViper(), emailHuntCmd
	t.Cleanup(func() { *viper.GetViper(), emailHuntCmd = previous, previousCommand })
	*viper.GetViper(), emailHuntCmd = *v, command
	require.NoError(t, command.Flags().Set("protocol", "SECRET"))
	viper.Set("hunter.debug_listen", "0.0.0.0:0")
	err := HuntCmd.PersistentPreRunE(command, nil)
	require.ErrorContains(t, err, "hunter.email.protocol supports only smtp")
	require.NotContains(t, err.Error(), "debug")
}

func TestHunterEmailRejectsExplicitEmptyEnvironmentAndCLI(t *testing.T) {
	for _, flag := range []string{"smtp-port"} {
		t.Run(flag, func(t *testing.T) {
			v, command := hunterEmailFixture(t)
			require.NoError(t, command.Flags().Set(flag, ""))
			_, err := resolveHunterEmailConfig(v, command.Flags())
			require.Error(t, err)
		})
	}
	v, command := hunterEmailFixture(t)
	t.Setenv(hunterconfig.EmailSMTPPortsSetting.Environment, "")
	_, err := resolveHunterEmailConfig(v, command.Flags())
	require.ErrorContains(t, err, hunterconfig.EmailSMTPPortsSetting.Key)
}

func TestHunterEmailExplicitEmptyOptionalSelectorClearsLowerPriority(t *testing.T) {
	v, command := hunterEmailFixture(t)
	readHunterEmailYAML(t, v, "hunter:\n  email:\n    sender: '*@file.test'\n    recipient: ''\n    subject: ''\n    keywords: ''\n")
	t.Setenv("LIPPYCAT_HUNTER_EMAIL_SENDER", "")
	config, err := resolveHunterEmailConfig(v, command.Flags())
	require.NoError(t, err)
	require.False(t, email.NewContentFilter(config.Content).HasFilters())
	t.Setenv("LIPPYCAT_HUNTER_EMAIL_SENDER", "*@environment.test")
	require.NoError(t, command.Flags().Set("sender", ""))
	config, err = resolveHunterEmailConfig(v, command.Flags())
	require.NoError(t, err)
	require.False(t, email.NewContentFilter(config.Content).HasFilters())
}

func TestHunterPOP3ResolvedPortsAndSourcePriority(t *testing.T) {
	v, command := hunterEmailFixture(t)
	require.NoError(t, command.Flags().Set("protocol", "pop3"))
	config, err := resolveHunterEmailConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []uint16{110}, config.Ports)
	readHunterEmailYAML(t, v, "hunter:\n  email:\n    pop3_ports: [invalid]\n")
	t.Setenv(hunterconfig.EmailPOP3PortsSetting.Environment, "1110")
	config, err = resolveHunterEmailConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []uint16{1110}, config.Ports)
	t.Setenv(hunterconfig.EmailPOP3PortsSetting.Environment, "invalid")
	require.NoError(t, command.Flags().Set("pop3-port", "2110,3110"))
	config, err = resolveHunterEmailConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []uint16{2110, 3110}, config.Ports)
}

func TestHunterPOP3RejectsUnsupportedSettingsBeforeRuntime(t *testing.T) {
	for _, tc := range []struct{ flag, value, reason string }{
		{"pop3-port", "995", "implicit TLS"}, {"pop3-port", "", "hunter.email.pop3_ports"},
		{"smtp-port", "25", "hunter.email.smtp_ports"}, {"forward-mode", "events", "packet forwarding only"},
	} {
		t.Run(tc.flag+tc.value, func(t *testing.T) {
			v, command := hunterEmailFixture(t)
			require.NoError(t, command.Flags().Set("protocol", "pop3"))
			require.NoError(t, command.Flags().Set(tc.flag, tc.value))
			_, err := resolveHunterEmailConfig(v, command.Flags())
			require.ErrorContains(t, err, tc.reason)
		})
	}
}

func TestHunterPOP3PreRunRejectsEventModeBeforeDebugSetup(t *testing.T) {
	v, command := hunterEmailFixture(t)
	previous, previousCommand := *viper.GetViper(), emailHuntCmd
	t.Cleanup(func() { *viper.GetViper(), emailHuntCmd = previous, previousCommand })
	*viper.GetViper(), emailHuntCmd = *v, command
	require.NoError(t, command.Flags().Set("protocol", "pop3"))
	require.NoError(t, command.Flags().Set("forward-mode", "events"))
	viper.Set("hunter.debug_listen", "0.0.0.0:0")
	err := HuntCmd.PersistentPreRunE(command, nil)
	require.ErrorContains(t, err, "packet forwarding only")
	require.NotContains(t, err.Error(), "debug")
}

func TestHunterIMAPAndAllResolvePlaintextPortsAndLocalPredicates(t *testing.T) {
	for _, protocol := range []string{"imap", "all"} {
		t.Run(protocol, func(t *testing.T) {
			v, command := hunterEmailFixture(t)
			require.NoError(t, command.Flags().Set("protocol", protocol))
			require.NoError(t, command.Flags().Set("mailbox", "shared*"))
			require.NoError(t, command.Flags().Set("command", "FETCH"))
			config, err := resolveHunterEmailConfig(v, command.Flags())
			require.NoError(t, err)
			require.Equal(t, []uint16{143}, config.NativePorts.IMAP)
			if protocol == "all" {
				require.Equal(t, []uint16{25, 587, 110, 143}, config.Ports)
				require.Equal(t, []uint16{25, 587}, config.NativePorts.SMTP)
				require.Equal(t, []uint16{110}, config.NativePorts.POP3)
			} else {
				require.Equal(t, []uint16{143}, config.Ports)
				require.Empty(t, config.NativePorts.SMTP)
				require.Empty(t, config.NativePorts.POP3)
			}
			filter := email.NewContentFilter(config.Content)
			require.True(t, filter.Match(&types.EmailMetadata{Protocol: "IMAP", IMAPMailbox: "shared inbox", IMAPCommand: "FETCH"}))
			require.False(t, filter.Match(&types.EmailMetadata{Command: "SMTP_DATA_COMPLETE"}), "unavailable IMAP predicates cannot select other protocols")
		})
	}
}
func TestHunterIMAPActivePortSourcePriority(t *testing.T) {
	v, command := hunterEmailFixture(t)
	require.NoError(t, command.Flags().Set("protocol", "imap"))
	readHunterEmailYAML(t, v, "hunter:\n  email:\n    imap_ports: [invalid]\n")
	t.Setenv(hunterconfig.EmailIMAPPortsSetting.Environment, "1143")
	config, err := resolveHunterEmailConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []uint16{1143}, config.Ports)
	t.Setenv(hunterconfig.EmailIMAPPortsSetting.Environment, "invalid")
	require.NoError(t, command.Flags().Set("imap-port", "2143"))
	config, err = resolveHunterEmailConfig(v, command.Flags())
	require.NoError(t, err)
	require.Equal(t, []uint16{2143}, config.Ports)
}
func TestHunterIMAPAndAllRejectUnsafeSelectedSettings(t *testing.T) {
	for _, tc := range []struct{ protocol, flag, value, reason string }{
		{"imap", "imap-port", "993", "implicit TLS"}, {"imap", "imap-port", "", "hunter.email.imap_ports"},
		{"imap", "smtp-port", "25", "hunter.email.smtp_ports"}, {"imap", "forward-mode", "EvEnTs", "packet forwarding only"},
		{"all", "forward-mode", "events", "packet forwarding only"}, {"all", "smtp-port", "143", "distinct across protocols"},
		{"all", "pop3-port", "25", "distinct across protocols"},
	} {
		t.Run(tc.protocol+tc.flag+tc.value, func(t *testing.T) {
			v, command := hunterEmailFixture(t)
			require.NoError(t, command.Flags().Set("protocol", tc.protocol))
			require.NoError(t, command.Flags().Set(tc.flag, tc.value))
			_, err := resolveHunterEmailConfig(v, command.Flags())
			require.ErrorContains(t, err, tc.reason)
		})
	}
}

func TestHunterSMTPEventModeChoosesCompletedSelectorAndValidatesBeforeDebug(t *testing.T) {
	v, cmd := hunterEmailFixture(t)
	v.Set(hunterForwardModeSetting.Key, "events")
	v.Set(hunterconfig.EmailSMTPPortsSetting.Key, "2525")
	v.Set(hunterconfig.EmailCaptureBodySetting.Key, true)
	v.Set(hunterconfig.EmailMaxBodySizeSetting.Key, 86)
	c, err := resolveHunterEmailConfig(v, cmd.Flags())
	require.NoError(t, err)
	cfg := hunter.Config{ForwardMode: "events"}
	hooks, err := c.forwardingHooks(&cfg)
	require.NoError(t, err)
	require.Nil(t, hooks.capturePass)
	require.Equal(t, []uint16{2525}, cfg.SMTPEvents.Ports)
	require.True(t, cfg.SMTPEvents.CaptureBody)
	require.Equal(t, 86, cfg.SMTPEvents.MaxBodySize)
	packets := cfg
	packets.ForwardMode = "packets"
	hooks, err = c.forwardingHooks(&packets)
	require.NoError(t, err)
	require.NotNil(t, hooks.capturePass)
	require.Nil(t, packets.SMTPEvents)

	v.Set(hunterconfig.EmailMaxBodySizeSetting.Key, eventanalysis.MaxReassembledApplicationBytes+1)
	_, err = resolveHunterEmailConfig(v, cmd.Flags())
	require.ErrorContains(t, err, "SMTP preview size")
	v.Set(hunterconfig.EmailMaxBodySizeSetting.Key, 86)
	v.Set(eventFallbackSetting.Key, true)
	old, oldCmd := *viper.GetViper(), emailHuntCmd
	t.Cleanup(func() { *viper.GetViper(), emailHuntCmd = old, oldCmd })
	*viper.GetViper(), emailHuntCmd = *v, cmd
	viper.Set("hunter.debug_listen", "0.0.0.0:0")
	err = HuntCmd.PersistentPreRunE(cmd, nil)
	require.ErrorContains(t, err, "SMTP event selection does not support packet fallback")
}
