package email

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/spf13/viper"
)

// ConfiguredBodyCapture validates local parser policy before allocating capture
// or output resources. IMAP body previews are not implemented; requesting all
// protocols would otherwise silently provide only partial body capture.
func ConfiguredBodyCapture() (cmdutil.EmailBodyConfig, error) {
	config, err := cmdutil.ResolveEmailBody(viper.GetViper(), nil, "email")
	if err != nil {
		return cmdutil.EmailBodyConfig{}, err
	}
	protocol := viper.GetString("email.protocol")
	if protocol == "" {
		protocol = "all"
	}
	if config.Capture && protocol != "smtp" && protocol != "pop3" {
		return cmdutil.EmailBodyConfig{}, fmt.Errorf("email.capture_body requires protocol smtp or pop3; IMAP body capture is unsupported")
	}
	return config, nil
}
