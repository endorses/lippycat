package hunterconfig

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var (
	EmailProtocolSetting    = cmdutil.StringSetting{Key: "hunter.email.protocol", Flag: "protocol", Environment: "LIPPYCAT_HUNTER_EMAIL_PROTOCOL", EnvironmentPrefix: "LIPPYCAT", Default: "smtp"}
	EmailSMTPPortsSetting   = cmdutil.StringSetting{Key: "hunter.email.smtp_ports", Flag: "smtp-port", Environment: "LIPPYCAT_HUNTER_EMAIL_SMTP_PORTS", EnvironmentPrefix: "LIPPYCAT", Default: "25,587"}
	EmailIMAPPortsSetting   = cmdutil.StringSetting{Key: "hunter.email.imap_ports", Flag: "imap-port", Environment: "LIPPYCAT_HUNTER_EMAIL_IMAP_PORTS", EnvironmentPrefix: "LIPPYCAT", Default: "143"}
	EmailPOP3PortsSetting   = cmdutil.StringSetting{Key: "hunter.email.pop3_ports", Flag: "pop3-port", Environment: "LIPPYCAT_HUNTER_EMAIL_POP3_PORTS", EnvironmentPrefix: "LIPPYCAT", Default: "110"}
	EmailCaptureBodySetting = cmdutil.BoolSetting{Key: "hunter.email.capture_body", Flag: "capture-body", Environment: "LIPPYCAT_HUNTER_EMAIL_CAPTURE_BODY", EnvironmentPrefix: "LIPPYCAT"}
	EmailMaxBodySizeSetting = cmdutil.CountSetting{Key: "hunter.email.max_body_size", Flag: "max-body-size", Environment: "LIPPYCAT_HUNTER_EMAIL_MAX_BODY_SIZE", EnvironmentPrefix: "LIPPYCAT", Default: 65536}
)

// EmailResources contains only hunter email resource settings. Inactive
// protocols retain their typed default ports for reporting.
type EmailResources struct {
	Protocol    string
	SMTPPorts   []uint16
	IMAPPorts   []uint16
	POP3Ports   []uint16
	Ports       []uint16
	CaptureBody bool
	MaxBodySize int
	Sources     map[string]cmdutil.SettingSource
}

// ProtocolActive reports whether the given SMTP, IMAP or POP3 protocol is selected.
func (r EmailResources) ProtocolActive(protocol string) bool {
	return r.Protocol == "all" || r.Protocol == protocol
}

// EmailStringSettingExplicit detects a flag, environment value or file
// setting independently of its value or a bound flag's default.
func EmailStringSettingExplicit(v *viper.Viper, flags *pflag.FlagSet, setting cmdutil.StringSetting) bool {
	if flags != nil && flags.Lookup(setting.Flag) != nil && flags.Changed(setting.Flag) {
		return true
	}
	if _, present := os.LookupEnv(setting.Environment); setting.Environment != "" && present {
		return true
	}
	return v.InConfig(setting.Key) || cmdutil.SelectedConfigExplicitlyNull(v, setting.Key)
}

// ResolveEmailResources resolves the selected protocol, plaintext server
// ports and body preview limits without reading local content selectors.
func ResolveEmailResources(v *viper.Viper, flags *pflag.FlagSet) (EmailResources, error) {
	r := EmailResources{Sources: make(map[string]cmdutil.SettingSource, 6)}
	var err error
	r.Protocol, r.Sources[EmailProtocolSetting.Key], err = EmailProtocolSetting.ResolveWithSource(v, flags)
	if err != nil {
		return EmailResources{}, err
	}
	switch r.Protocol {
	case "smtp", "imap", "pop3", "all":
	default:
		return EmailResources{}, fmt.Errorf("%s supports only smtp, pop3, imap and all", EmailProtocolSetting.Key)
	}

	seen := make(map[uint16]struct{})
	for _, entry := range []struct {
		protocol string
		setting  cmdutil.StringSetting
		target   *[]uint16
	}{
		{"smtp", EmailSMTPPortsSetting, &r.SMTPPorts},
		{"pop3", EmailPOP3PortsSetting, &r.POP3Ports},
		{"imap", EmailIMAPPortsSetting, &r.IMAPPorts},
	} {
		active := r.ProtocolActive(entry.protocol)
		text, source := entry.setting.Default, cmdutil.SourceDefault
		if active {
			text, source, err = entry.setting.ResolveWithSource(v, flags)
			if err != nil {
				return EmailResources{}, err
			}
		} else if EmailStringSettingExplicit(v, flags, entry.setting) {
			return EmailResources{}, fmt.Errorf("%s is unsupported for the selected email protocol", entry.setting.Key)
		}
		ports, err := parseEmailPorts(text, entry.setting.Key)
		if err != nil {
			return EmailResources{}, err
		}
		*entry.target, r.Sources[entry.setting.Key] = ports, source
		if !active {
			continue
		}
		for _, port := range ports {
			if _, exists := seen[port]; exists {
				return EmailResources{}, fmt.Errorf("email server ports must be distinct across protocols")
			}
			seen[port] = struct{}{}
		}
		r.Ports = append(r.Ports, ports...)
	}

	r.CaptureBody, r.Sources[EmailCaptureBodySetting.Key], err = EmailCaptureBodySetting.ResolveWithSource(v, flags)
	if err != nil {
		return EmailResources{}, err
	}
	r.MaxBodySize, r.Sources[EmailMaxBodySizeSetting.Key], err = EmailMaxBodySizeSetting.ResolveWithSource(v, flags)
	if err != nil {
		return EmailResources{}, err
	}
	if r.MaxBodySize <= 0 || uint64(r.MaxBodySize) > math.MaxInt32 {
		return EmailResources{}, fmt.Errorf("%s must be between 1 and 2147483647 bytes", EmailMaxBodySizeSetting.Key)
	}
	return r, nil
}

func parseEmailPorts(text, key string) ([]uint16, error) {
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
