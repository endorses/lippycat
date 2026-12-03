//go:build tap || all

package tap

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var tapEmailProtocolSetting = tapEmailTextSetting("protocol", "protocol", "all")
var tapEmailSMTPPortsSetting = tapEmailTextSetting("smtp_ports", "smtp-port", "25,587")
var tapEmailIMAPPortsSetting = tapEmailTextSetting("imap_ports", "imap-port", "143")
var tapEmailPOP3PortsSetting = tapEmailTextSetting("pop3_ports", "pop3-port", "110")

func tapEmailTextSetting(leaf, flag, fallback string) cmdutil.StringSetting {
	return cmdutil.StringSetting{Key: "tap.email." + leaf, Flag: flag, EnvironmentPrefix: "LIPPYCAT", Environment: "LIPPYCAT_TAP_EMAIL_" + strings.ToUpper(leaf), Default: fallback}
}

type tapEmailConfig struct {
	Protocol                                                               string
	Ports                                                                  []uint16
	NativePorts                                                            email.NativeMailProtocols
	Content                                                                email.ContentFilterConfig
	CaptureBody                                                            bool
	MaxBodySize                                                            int
	BodyCaptureExplicit, BodySizeExplicit                                  bool
	AddressesFile, SendersFile, RecipientsFile, SubjectsFile, KeywordsFile string
	publishSMTP                                                            func(email.SMTPCompletion)
}
type tapEmailConfigKey struct{}

func prepareTapEmailCommand(cmd *cobra.Command) error {
	c, err := resolveTapEmailConfig(viper.GetViper(), cmd.Flags())
	if err != nil {
		return err
	}
	if _, err = c.analysisConfig(); err != nil {
		return err
	}
	c, err = c.loadSelectors()
	if err != nil {
		return err
	}
	if _, err = c.analysisConfig(); err != nil {
		return err
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(context.WithValue(ctx, tapEmailConfigKey{}, c))
	return nil
}
func tapEmailCommandConfig(cmd *cobra.Command) (tapEmailConfig, error) {
	if ctx := cmd.Context(); ctx != nil {
		if c, ok := ctx.Value(tapEmailConfigKey{}).(tapEmailConfig); ok {
			return c.clone(), nil
		}
	}
	c, err := resolveTapEmailConfig(viper.GetViper(), cmd.Flags())
	if err != nil {
		return c, err
	}
	if _, err = c.analysisConfig(); err != nil {
		return c, err
	}
	return c.loadSelectors()
}
func tapEmailSettingExplicit(v *viper.Viper, flags *pflag.FlagSet, s cmdutil.StringSetting) bool {
	if flags != nil && flags.Lookup(s.Flag) != nil && flags.Changed(s.Flag) {
		return true
	}
	if _, ok := os.LookupEnv(s.Environment); ok {
		return true
	}
	return v.InConfig(s.Key) || cmdutil.SelectedConfigExplicitlyNull(v, s.Key)
}

// Resolve scalar settings before reading files or opening runtime resources.
// Diagnostics identify settings and never include private selector values.
func resolveTapEmailConfig(v *viper.Viper, flags *pflag.FlagSet) (tapEmailConfig, error) {
	var c tapEmailConfig
	var err error
	c.Protocol, err = tapEmailProtocolSetting.Resolve(v, flags)
	if err != nil {
		return c, err
	}
	if c.Protocol != "smtp" && c.Protocol != "imap" && c.Protocol != "pop3" && c.Protocol != "all" {
		return c, fmt.Errorf("tap.email.protocol supports only smtp, imap, pop3 and all")
	}
	c.Content.IMAPCommandsOnly = c.Protocol == "imap" || c.Protocol == "all"
	seen := make(map[uint16]bool)
	for _, item := range []struct {
		protocol string
		setting  cmdutil.StringSetting
		target   *[]uint16
	}{
		{"smtp", tapEmailSMTPPortsSetting, &c.NativePorts.SMTP}, {"imap", tapEmailIMAPPortsSetting, &c.NativePorts.IMAP}, {"pop3", tapEmailPOP3PortsSetting, &c.NativePorts.POP3},
	} {
		if c.Protocol != "all" && c.Protocol != item.protocol {
			if tapEmailSettingExplicit(v, flags, item.setting) {
				return c, fmt.Errorf("%s is unavailable for the selected email protocol", item.setting.Key)
			}
			continue
		}
		text, err := item.setting.Resolve(v, flags)
		if err != nil {
			return c, err
		}
		parsed, err := parseTapTLSPorts(text)
		if err != nil {
			return c, fmt.Errorf("%s requires distinct decimal ports from 1 through 65535", item.setting.Key)
		}
		ports := make([]uint16, len(parsed))
		for i, port := range parsed {
			ports[i] = uint16(port)
		}
		for _, port := range ports {
			if port == 465 || port == 993 || port == 995 {
				return c, fmt.Errorf("%s cannot include implicit TLS ports; encrypted email content analysis is unsupported", item.setting.Key)
			}
			if seen[port] {
				return c, fmt.Errorf("tap email server ports must be distinct across protocols")
			}
			seen[port] = true
		}
		*item.target = ports
		c.Ports = append(c.Ports, ports...)
	}
	body, err := cmdutil.ResolveEmailBodyWithEnvPrefix(v, flags, "tap.email", "LIPPYCAT")
	if err != nil {
		return c, err
	}
	c.CaptureBody, c.MaxBodySize = body.Capture, body.MaxBytes
	c.BodyCaptureExplicit = tapEmailSettingExplicit(v, flags, tapEmailTextSetting("capture_body", "capture-body", ""))
	c.BodySizeExplicit = tapEmailSettingExplicit(v, flags, tapEmailTextSetting("max_body_size", "max-body-size", ""))
	for _, item := range []struct {
		leaf, flag string
		target     *[]string
	}{
		{"address_pattern", "address", &c.Content.AddressPatterns}, {"sender_pattern", "sender", &c.Content.SenderPatterns}, {"recipient_pattern", "recipient", &c.Content.RecipientPatterns}, {"subject_pattern", "subject", &c.Content.SubjectPatterns}, {"mailbox_pattern", "mailbox", &c.Content.MailboxPatterns}, {"command_pattern", "command", &c.Content.CommandPatterns},
	} {
		setting := tapEmailTextSetting(item.leaf, item.flag, "")
		text, err := setting.Resolve(v, flags)
		if err != nil {
			return c, err
		}
		if text == "" {
			continue
		}
		if !utf8.ValidString(text) || strings.ContainsFunc(text, unicode.IsControl) {
			return c, fmt.Errorf("%s requires valid text without control characters", setting.Key)
		}
		if (item.flag == "mailbox" || item.flag == "command") && !c.Content.IMAPCommandsOnly {
			return c, fmt.Errorf("%s requires protocol imap or all; POP3 command selection is unsupported", setting.Key)
		}
		*item.target = []string{strings.Clone(text)}
	}
	for _, item := range []struct {
		leaf, flag string
		target     *string
	}{
		{"addresses_file", "addresses-file", &c.AddressesFile}, {"senders_file", "senders-file", &c.SendersFile}, {"recipients_file", "recipients-file", &c.RecipientsFile}, {"subjects_file", "subjects-file", &c.SubjectsFile}, {"keywords_file", "keywords-file", &c.KeywordsFile},
	} {
		*item.target, err = tapEmailTextSetting(item.leaf, item.flag, "").Resolve(v, flags)
		if err != nil {
			return c, err
		}
	}
	if err = c.Content.Validate(); err != nil {
		return c, err
	}
	return c, nil
}
func (c tapEmailConfig) clone() tapEmailConfig {
	c.Ports = slices.Clone(c.Ports)
	c.NativePorts.SMTP = slices.Clone(c.NativePorts.SMTP)
	c.NativePorts.IMAP = slices.Clone(c.NativePorts.IMAP)
	c.NativePorts.POP3 = slices.Clone(c.NativePorts.POP3)
	c.Content.AddressPatterns = slices.Clone(c.Content.AddressPatterns)
	c.Content.SenderPatterns = slices.Clone(c.Content.SenderPatterns)
	c.Content.RecipientPatterns = slices.Clone(c.Content.RecipientPatterns)
	c.Content.SubjectPatterns = slices.Clone(c.Content.SubjectPatterns)
	c.Content.MailboxPatterns = slices.Clone(c.Content.MailboxPatterns)
	c.Content.CommandPatterns = slices.Clone(c.Content.CommandPatterns)
	c.Content.Keywords = slices.Clone(c.Content.Keywords)
	return c
}
func (c tapEmailConfig) loadSelectors() (tapEmailConfig, error) {
	c = c.clone()
	for _, item := range []struct {
		path, key string
		target    *[]string
		load      func(string) ([]string, error)
	}{
		{c.AddressesFile, "addresses_file", &c.Content.AddressPatterns, email.LoadEmailPatternsFromFile}, {c.SendersFile, "senders_file", &c.Content.SenderPatterns, email.LoadEmailPatternsFromFile}, {c.RecipientsFile, "recipients_file", &c.Content.RecipientPatterns, email.LoadEmailPatternsFromFile}, {c.SubjectsFile, "subjects_file", &c.Content.SubjectPatterns, email.LoadSubjectPatternsFromFile}, {c.KeywordsFile, "keywords_file", &c.Content.Keywords, email.LoadKeywordsFromFile},
	} {
		if item.path == "" {
			continue
		}
		patterns, err := item.load(item.path)
		if err != nil {
			return c, fmt.Errorf("tap.email.%s could not load selected patterns", item.key)
		}
		if len(patterns) == 0 {
			return c, fmt.Errorf("tap.email.%s requires at least one valid pattern", item.key)
		}
		*item.target = append(*item.target, patterns...)
	}
	if err := c.Content.Validate(); err != nil {
		return c, err
	}
	return c, nil
}
func (c tapEmailConfig) streamProcessorConfig(packetLimit int) (email.SMTPStreamFactoryConfig, error) {
	if packetLimit <= 0 {
		return email.SMTPStreamFactoryConfig{}, fmt.Errorf("email capture packet limit must be positive")
	}
	limits := email.DefaultMailBufferConfig()
	limits.MaxPackets = min(limits.MaxPackets, packetLimit)
	limits.MaxSessionPackets = min(limits.MaxSessionPackets, limits.MaxPackets)
	normalized, err := limits.Normalize()
	if err != nil {
		return email.SMTPStreamFactoryConfig{}, err
	}
	return email.SMTPStreamFactoryConfig{ServerPorts: slices.Clone(c.Ports), CaptureBody: c.CaptureBody, MaxBodySize: c.MaxBodySize, HunterBuffer: normalized}, nil
}
