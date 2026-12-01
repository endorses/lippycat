package hunterconfig

import (
	"fmt"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// ResolveEmail adds the same protocol resources used by hunt email to the
// common diagnostic context. Message selectors remain outside the report.
func ResolveEmail(v *viper.Viper, flags *pflag.FlagSet) (Resources, error) {
	r, err := Resolve(v, flags)
	if err != nil {
		return Resources{}, err
	}
	mail, err := ResolveEmailResources(v, flags)
	if err != nil {
		return Resources{}, err
	}
	if err := ValidateEmailForwarding(v, flags, mail.Protocol, r.forwardMode.effective); err != nil {
		return Resources{}, err
	}
	if r.forwardMode.effective == "events" {
		smtp := eventanalysis.SMTPConfig{Ports: mail.SMTPPorts, CaptureBody: mail.CaptureBody, MaxBodySize: mail.MaxBodySize}
		if err := smtp.Validate(); err != nil {
			return Resources{}, err
		}
	}
	r.email = &mail
	for key, source := range mail.Sources {
		r.sources[key] = source
	}
	return r, nil
}

func ValidateEmailForwarding(v *viper.Viper, flags *pflag.FlagSet, protocol, mode string) error {
	if !strings.EqualFold(mode, "events") {
		return nil
	}
	if protocol != "smtp" {
		return fmt.Errorf("POP3, IMAP and combined email hunters support packet forwarding only; event forwarding is unsupported")
	}
	fallback, err := EventFallbackSetting.Resolve(v, flags)
	if err != nil {
		return err
	}
	if fallback {
		return fmt.Errorf("SMTP event selection does not support packet fallback")
	}
	return nil
}
