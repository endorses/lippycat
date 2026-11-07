//go:build tap || all

package tap

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var emailBodyFlags *pflag.FlagSet

func resolveTapEmailBody() (cmdutil.EmailBodyConfig, error) {
	config, err := cmdutil.ResolveEmailBody(viper.GetViper(), emailBodyFlags, "tap.email")
	if err != nil {
		return config, err
	}
	protocol, err := (cmdutil.StringSetting{Key: "tap.email.protocol", Flag: "protocol", Default: "all"}).Resolve(viper.GetViper(), emailBodyFlags)
	if err != nil {
		return config, err
	}
	if config.Capture && protocol != "smtp" {
		return config, fmt.Errorf("tap.email.capture_body requires protocol smtp; IMAP and POP3 body analysis is unsupported by tap")
	}
	return config, nil
}

func applyTapEmailBody(config *processor.Config) error {
	body, err := resolveTapEmailBody()
	if err != nil {
		return err
	}
	// Preserve an independent log body opt-in when the email-specific switch is
	// omitted. Explicit false overrides it and never becomes an implicit opt-in.
	explicit := (emailBodyFlags != nil && emailBodyFlags.Changed("capture-body")) || viper.IsSet("tap.email.capture_body") || cmdutil.SelectedConfigExplicitlyNull(viper.GetViper(), "tap.email.capture_body")
	explicitSize := (emailBodyFlags != nil && emailBodyFlags.Changed("max-body-size")) || viper.IsSet("tap.email.max_body_size") || cmdutil.SelectedConfigExplicitlyNull(viper.GetViper(), "tap.email.max_body_size")
	if !explicit && !explicitSize {
		return nil
	}
	if config.LogConfig == nil {
		config.LogConfig = &processor.StructuredLogConfig{}
	}
	clone := *config.LogConfig
	if explicit {
		clone.IncludeEmailBodyPreview = body.Capture
	}
	clone.EmailBodyPreviewMaxBytes = body.MaxBytes
	config.LogConfig = &clone
	return nil
}
