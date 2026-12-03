//go:build tap || all

package tap

import (
	"github.com/endorses/lippycat/internal/pkg/cmdutil"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

var emailBodyFlags *pflag.FlagSet

func resolveTapEmailBody() (cmdutil.EmailBodyConfig, error) {
	return cmdutil.ResolveEmailBodyWithEnvPrefix(viper.GetViper(), emailBodyFlags, "tap.email", "LIPPYCAT")
}

func applyTapEmailBody(config *processor.Config) error {
	body, err := resolveTapEmailBody()
	if err != nil {
		return err
	}
	// Preserve an independent log body opt-in when the email-specific switch is
	// omitted. Explicit false overrides it and never becomes an implicit opt-in.
	explicit := body.CaptureSource != cmdutil.SourceDefault
	explicitSize := body.SizeSource != cmdutil.SourceDefault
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
