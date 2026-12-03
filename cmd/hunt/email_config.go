//go:build hunter || all

package hunt

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/hunterconfig"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

func hunterEmailTextSetting(leaf, flag string) cmdutil.StringSetting {
	return cmdutil.StringSetting{Key: "hunter.email." + leaf, Flag: flag, Environment: "LIPPYCAT_HUNTER_EMAIL_" + strings.ToUpper(leaf), EnvironmentPrefix: "LIPPYCAT"}
}

type hunterEmailConfig struct {
	Protocol    string
	Ports       []uint16
	CaptureBody bool
	MaxBodySize int
	Content     email.ContentFilterConfig
	NativePorts email.NativeMailProtocols
}

// Resolve before logging or starting the runtime. Rejected values can contain
// message content, so errors identify settings without copying their values.
func resolveHunterEmailConfig(v *viper.Viper, flags *pflag.FlagSet) (hunterEmailConfig, error) {
	resources, err := hunterconfig.ResolveEmailResources(v, flags)
	if err != nil {
		return hunterEmailConfig{}, err
	}
	result := hunterEmailConfig{
		Protocol:    resources.Protocol,
		Ports:       resources.Ports,
		CaptureBody: resources.CaptureBody,
		MaxBodySize: resources.MaxBodySize,
	}
	if resources.ProtocolActive("smtp") {
		result.NativePorts.SMTP = resources.SMTPPorts
	}
	if resources.ProtocolActive("pop3") {
		result.NativePorts.POP3 = resources.POP3Ports
	}
	if resources.ProtocolActive("imap") {
		result.NativePorts.IMAP = resources.IMAPPorts
		result.Content.IMAPCommandsOnly = true
	}
	if !result.Content.IMAPCommandsOnly {
		for _, item := range []struct{ leaf, flag string }{{"mailbox", "mailbox"}, {"command", "command"}} {
			setting := hunterEmailTextSetting(item.leaf, item.flag)
			if hunterconfig.EmailStringSettingExplicit(v, flags, setting) {
				return result, fmt.Errorf("%s is unsupported for the selected email protocol", setting.Key)
			}
		}
	}
	mode, err := hunterForwardModeSetting.Resolve(v, flags)
	if err != nil {
		return result, err
	}
	eventMode := strings.EqualFold(mode, "events")
	if eventMode && result.Protocol != "smtp" {
		if err := hunterconfig.ValidateEmailForwarding(v, flags, result.Protocol, mode); err != nil {
			return result, err
		}
	}
	for _, item := range []struct {
		leaf, flag string
		target     *[]string
	}{
		{"sender", "sender", &result.Content.SenderPatterns},
		{"recipient", "recipient", &result.Content.RecipientPatterns},
		{"subject", "subject", &result.Content.SubjectPatterns},
		{"keywords", "keywords", &result.Content.Keywords},
		{"mailbox", "mailbox", &result.Content.MailboxPatterns},
		{"command", "command", &result.Content.CommandPatterns},
	} {
		setting := hunterEmailTextSetting(item.leaf, item.flag)
		text, err := setting.Resolve(v, flags)
		if err != nil {
			return result, err
		}
		// Empty is an explicit clearing value for an optional local selector.
		// Keep it selected rather than falling back to a lower-priority pattern.
		if text == "" {
			continue
		}
		for _, part := range strings.Split(text, ",") {
			part = strings.TrimSpace(part)
			if part == "" || !utf8.ValidString(part) || strings.ContainsFunc(part, unicode.IsControl) {
				return result, fmt.Errorf("%s must contain nonempty comma-separated text without control characters", setting.Key)
			}
			*item.target = append(*item.target, part)
		}
	}
	if err := result.Content.Validate(); err != nil {
		return result, err
	}
	if eventMode {
		if err := hunterconfig.ValidateEmailForwarding(v, flags, result.Protocol, mode); err != nil {
			return result, err
		}
		if err := result.eventConfig().Validate(); err != nil {
			return result, err
		}
	}
	return result, nil
}

func (c hunterEmailConfig) eventConfig() *hunter.SMTPEventConfig {
	return &hunter.SMTPEventConfig{Ports: c.NativePorts.SMTP, CaptureBody: c.CaptureBody, MaxBodySize: c.MaxBodySize, Content: c.Content}
}

func (c hunterEmailConfig) forwardingHooks(config *hunter.Config) (hunterRuntimeHooks, error) {
	if config.ForwardMode != "events" {
		config.SMTPEvents = nil
		return hunterRuntimeHooks{capturePass: hunterEmailProtocolPassFactory(c)}, nil
	}
	if c.Protocol != "smtp" || config.EventFallbackToPackets {
		return hunterRuntimeHooks{}, fmt.Errorf("SMTP event selection requires the SMTP protocol and exclusive event forwarding")
	}
	event := c.eventConfig()
	if err := event.Validate(); err != nil {
		return hunterRuntimeHooks{}, err
	}
	config.SMTPEvents = event
	return hunterRuntimeHooks{}, nil
}
