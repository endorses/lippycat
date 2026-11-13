//go:build tap || all

package tap

import (
	"slices"

	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/processor"
)

func (c tapEmailConfig) analysisConfig() (*eventanalysis.SMTPConfig, error) {
	if len(c.NativePorts.SMTP) == 0 {
		return &eventanalysis.SMTPConfig{}, nil
	}
	filter := email.NewContentFilter(c.Content)
	profile := &eventanalysis.SMTPConfig{
		Ports: slices.Clone(c.NativePorts.SMTP), CaptureBody: c.CaptureBody, MaxBodySize: c.MaxBodySize,
		Selector: eventanalysis.SMTPMessageSelectorFunc(filter.Match),
	}
	return profile, profile.Validate()
}

func (c tapEmailConfig) applyBodyLogConfig(config *processor.Config) {
	if !c.BodyCaptureExplicit && !c.BodySizeExplicit {
		return
	}
	var owned processor.StructuredLogConfig
	if config.LogConfig != nil {
		owned = *config.LogConfig
	}
	if c.BodyCaptureExplicit {
		owned.IncludeEmailBodyPreview = c.CaptureBody
	}
	owned.EmailBodyPreviewMaxBytes = c.MaxBodySize
	config.LogConfig = &owned
}
