package http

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
		{"host", c.HostPatterns},
		{"URL", c.URLPatterns},
		{"user-agent", c.UserAgentPatterns},
		{"content-type", c.ContentTypePatterns},
		{"keyword", c.Keywords},
	} {
		for index, pattern := range field.patterns {
			if !utf8.ValidString(pattern) {
				return fmt.Errorf("invalid HTTP %s selector encoding at index %d", field.name, index)
			}
			if err := filtering.ValidateGlobPattern(pattern); err != nil {
				return fmt.Errorf("invalid HTTP %s selector at index %d: %w", field.name, index, err)
			}
			if field.name == "host" {
				if _, ok := CanonicalSelectionHost(pattern, true); !ok {
					return fmt.Errorf("invalid HTTP host selector at index %d", index)
				}
			}
			if field.name == "URL" && !ValidSelectionURLPattern(pattern) {
				return fmt.Errorf("invalid HTTP URL selector at index %d", index)
			}
		}
	}
	return nil
}

// ValidateConfiguredContentFilter checks the resolved local selectors without
// creating filters, opening capture, or changing configuration.
func ValidateConfiguredContentFilter() error { return buildContentFilterConfig().Validate() }

// buildContentFilterConfig resolves single selectors and pattern-file lists.
func buildContentFilterConfig() ContentFilterConfig {
	return contentFilterConfigFromViper(viper.GetViper())
}

func contentFilterConfigFromViper(v *viper.Viper) ContentFilterConfig {
	config := ContentFilterConfig{
		Methods: v.GetStringSlice("http.methods"), StatusCodes: v.GetStringSlice("http.status_codes"),
		Keywords: v.GetStringSlice("http.keywords"), CaptureBody: v.GetBool("http.capture_body"),
	}
	for _, field := range []struct {
		single, multiple string
		target           *[]string
	}{
		{"host_pattern", "host_patterns", &config.HostPatterns},
		{"path_pattern", "url_patterns", &config.URLPatterns},
		{"user_agent_pattern", "user_agent_patterns", &config.UserAgentPatterns},
		{"content_type_pattern", "content_type_patterns", &config.ContentTypePatterns},
	} {
		if value := v.GetString("http." + field.single); value != "" {
			*field.target = append(*field.target, value)
		}
		*field.target = append(*field.target, v.GetStringSlice("http."+field.multiple)...)
	}
	return config
}
