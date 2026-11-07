package email

import (
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/spf13/viper"
	"unicode/utf8"
)

// Validate checks glob and keyword patterns before constructing parser or sink
// ownership. Empty lists remain omission; an empty entry is an invalid pattern.
func (c ContentFilterConfig) Validate() error {
	for _, field := range []struct {
		name     string
		patterns []string
	}{
		{"sender", c.SenderPatterns},
		{"recipient", c.RecipientPatterns},
		{"address", c.AddressPatterns},
		{"subject", c.SubjectPatterns},
		{"mailbox", c.MailboxPatterns},
		{"command", c.CommandPatterns},
		{"keyword", c.Keywords},
	} {
		for index, pattern := range field.patterns {
			if !utf8.ValidString(pattern) {
				return fmt.Errorf("invalid email %s selector encoding at index %d", field.name, index)
			}
			if err := filtering.ValidateGlobPattern(pattern); err != nil {
				return fmt.Errorf("invalid email %s selector at index %d: %w", field.name, index, err)
			}
		}
	}
	return nil
}

// ValidateConfiguredContentFilter checks the resolved local selectors without
// creating filters, opening capture, or changing configuration.
func ValidateConfiguredContentFilter() error {
	if _, err := ConfiguredBodyCapture(); err != nil {
		return err
	}
	return buildContentFilterConfig().Validate()
}

// buildContentFilterConfig builds a ContentFilterConfig from viper configuration.
func buildContentFilterConfig() ContentFilterConfig {
	return contentFilterConfigFromViper(viper.GetViper())
}

func contentFilterConfigFromViper(v *viper.Viper) ContentFilterConfig {
	config := ContentFilterConfig{}

	// Load single patterns from viper
	if pattern := v.GetString("email.address_pattern"); pattern != "" {
		config.AddressPatterns = []string{pattern}
	}
	if pattern := v.GetString("email.sender_pattern"); pattern != "" {
		config.SenderPatterns = []string{pattern}
	}
	if pattern := v.GetString("email.recipient_pattern"); pattern != "" {
		config.RecipientPatterns = []string{pattern}
	}
	if pattern := v.GetString("email.subject_pattern"); pattern != "" {
		config.SubjectPatterns = []string{pattern}
	}
	if pattern := v.GetString("email.mailbox_pattern"); pattern != "" {
		config.MailboxPatterns = []string{pattern}
	}
	if pattern := v.GetString("email.command_pattern"); pattern != "" {
		config.CommandPatterns = []string{pattern}
	}

	// Append patterns loaded from files
	if patterns := v.GetStringSlice("email.address_patterns"); len(patterns) > 0 {
		config.AddressPatterns = append(config.AddressPatterns, patterns...)
	}
	if patterns := v.GetStringSlice("email.sender_patterns"); len(patterns) > 0 {
		config.SenderPatterns = append(config.SenderPatterns, patterns...)
	}
	if patterns := v.GetStringSlice("email.recipient_patterns"); len(patterns) > 0 {
		config.RecipientPatterns = append(config.RecipientPatterns, patterns...)
	}
	if patterns := v.GetStringSlice("email.subject_patterns"); len(patterns) > 0 {
		config.SubjectPatterns = append(config.SubjectPatterns, patterns...)
	}
	if patterns := v.GetStringSlice("email.mailbox_patterns"); len(patterns) > 0 {
		config.MailboxPatterns = append(config.MailboxPatterns, patterns...)
	}
	if patterns := v.GetStringSlice("email.command_patterns"); len(patterns) > 0 {
		config.CommandPatterns = append(config.CommandPatterns, patterns...)
	}

	// Load keywords for Aho-Corasick matching
	if keywords := v.GetStringSlice("email.keywords"); len(keywords) > 0 {
		config.Keywords = keywords
	}

	return config
}
