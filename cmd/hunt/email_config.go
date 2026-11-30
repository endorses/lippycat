//go:build hunter || all

package hunt

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var hunterEmailProtocolSetting = cmdutil.StringSetting{Key: "hunter.email.protocol", Flag: "protocol", Environment: "LIPPYCAT_HUNTER_EMAIL_PROTOCOL", Default: "smtp"}
var hunterEmailPortsSetting = cmdutil.StringSetting{Key: "hunter.email.smtp_ports", Flag: "smtp-port", Environment: "LIPPYCAT_HUNTER_EMAIL_SMTP_PORTS", Default: "25,587"}
var hunterEmailIMAPPortsSetting = cmdutil.StringSetting{Key: "hunter.email.imap_ports", Flag: "imap-port", Environment: "LIPPYCAT_HUNTER_EMAIL_IMAP_PORTS", Default: "143"}
var hunterEmailPOP3PortsSetting = cmdutil.StringSetting{Key: "hunter.email.pop3_ports", Flag: "pop3-port", Environment: "LIPPYCAT_HUNTER_EMAIL_POP3_PORTS", Default: "110"}
var hunterEmailBodySizeSetting = cmdutil.CountSetting{Key: "hunter.email.max_body_size", Flag: "max-body-size", Environment: "LIPPYCAT_HUNTER_EMAIL_MAX_BODY_SIZE", Default: 65536}

func hunterEmailTextSetting(leaf, flag string) cmdutil.StringSetting {
	return cmdutil.StringSetting{Key: "hunter.email." + leaf, Flag: flag, Environment: "LIPPYCAT_HUNTER_EMAIL_" + strings.ToUpper(leaf)}
}

type hunterEmailConfig struct {
	Protocol    string
	Ports       []uint16
	CaptureBody bool
	MaxBodySize int
	Content     email.ContentFilterConfig
	NativePorts email.NativeMailProtocols
}

func emailSettingExplicit(v *viper.Viper, flags *pflag.FlagSet, setting cmdutil.StringSetting) bool {
	if flags != nil && flags.Lookup(setting.Flag) != nil && flags.Changed(setting.Flag) {
		return true
	}
	if _, present := os.LookupEnv(setting.Environment); setting.Environment != "" && present {
		return true
	}
	return v.InConfig(setting.Key) || cmdutil.SelectedConfigExplicitlyNull(v, setting.Key)
}

// Resolve before logging or starting the runtime. Rejected values can contain
// message content, so errors identify settings without copying their values.
func resolveHunterEmailConfig(v *viper.Viper, flags *pflag.FlagSet) (hunterEmailConfig, error) {
	var result hunterEmailConfig
	protocol, err := hunterEmailProtocolSetting.Resolve(v, flags)
	if err != nil {
		return result, err
	}
	if protocol != "smtp" && protocol != "pop3" && protocol != "imap" && protocol != "all" {
		return result, fmt.Errorf("%s supports only smtp, pop3, imap and all", hunterEmailProtocolSetting.Key)
	}
	result.Protocol = protocol
	result.Content.IMAPCommandsOnly = protocol == "imap" || protocol == "all"
	if protocol != "imap" && protocol != "all" {
		for _, item := range []struct{ leaf, flag string }{{"mailbox", "mailbox"}, {"command", "command"}} {
			setting := hunterEmailTextSetting(item.leaf, item.flag)
			if emailSettingExplicit(v, flags, setting) {
				return result, fmt.Errorf("%s is unsupported for the selected email protocol", setting.Key)
			}
		}
	}
	mode, err := hunterForwardModeSetting.Resolve(v, flags)
	if err != nil {
		return result, err
	}
	eventMode := strings.EqualFold(mode, "events")
	if eventMode && protocol != "smtp" {
		return result, fmt.Errorf("POP3, IMAP and combined email hunters support packet forwarding only; event forwarding is unsupported")
	}
	seen := make(map[uint16]struct{})
	for _, entry := range []struct {
		protocol string
		setting  cmdutil.StringSetting
		target   *[]uint16
	}{
		{"smtp", hunterEmailPortsSetting, &result.NativePorts.SMTP},
		{"pop3", hunterEmailPOP3PortsSetting, &result.NativePorts.POP3},
		{"imap", hunterEmailIMAPPortsSetting, &result.NativePorts.IMAP},
	} {
		if protocol != "all" && protocol != entry.protocol {
			if emailSettingExplicit(v, flags, entry.setting) {
				return result, fmt.Errorf("%s is unsupported for the selected email protocol", entry.setting.Key)
			}
			continue
		}
		text, err := entry.setting.Resolve(v, flags)
		if err != nil {
			return result, err
		}
		ports, err := parseHunterEmailPortsForSetting(text, entry.setting.Key)
		if err != nil {
			return result, err
		}
		for _, port := range ports {
			if _, exists := seen[port]; exists {
				return result, fmt.Errorf("email server ports must be distinct across protocols")
			}
			seen[port] = struct{}{}
		}
		*entry.target = ports
		result.Ports = append(result.Ports, ports...)
	}
	result.CaptureBody, err = hunterEmailCaptureBodySetting.Resolve(v, flags)
	if err != nil {
		return result, err
	}
	result.MaxBodySize, err = hunterEmailBodySizeSetting.Resolve(v, flags)
	if err != nil {
		return result, err
	}
	if result.MaxBodySize <= 0 || uint64(result.MaxBodySize) > math.MaxInt32 {
		return result, fmt.Errorf("%s must be between 1 and 2147483647 bytes", hunterEmailBodySizeSetting.Key)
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
		fallback, err := eventFallbackSetting.Resolve(v, flags)
		if err != nil {
			return result, err
		}
		if fallback {
			return result, fmt.Errorf("SMTP event selection does not support packet fallback")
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

func parseHunterEmailPorts(text string) ([]uint16, error) {
	return parseHunterEmailPortsForSetting(text, hunterEmailPortsSetting.Key)
}

func parseHunterEmailPortsForSetting(text, key string) ([]uint16, error) {
	invalid := func() ([]uint16, error) {
		return nil, fmt.Errorf("%s must contain distinct decimal ports from 1 through 65535", key)
	}
	parts := strings.Split(text, ",")
	if len(parts) > 65535 {
		return invalid()
	}
	ports := make([]uint16, 0, len(parts))
	seen := make(map[uint16]struct{}, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || strings.ContainsFunc(part, func(r rune) bool { return r < '0' || r > '9' }) {
			return invalid()
		}
		value, err := strconv.ParseUint(part, 10, 16)
		if err != nil || value == 0 {
			return invalid()
		}
		port := uint16(value)
		if port == 465 || port == 993 || port == 995 {
			return nil, fmt.Errorf("%s cannot include implicit TLS ports: encrypted email content analysis is unsupported", key)
		}
		if _, duplicate := seen[port]; duplicate {
			return invalid()
		}
		seen[port] = struct{}{}
		ports = append(ports, port)
	}
	return ports, nil
}
