//go:build cli || hunter || tap || tui || all

package tls

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/spf13/viper"
)

// Validate checks SNI and fingerprint patterns without publishing a filter.
func (c ContentFilterConfig) Validate() error {
	for i, pattern := range c.SNIPatterns {
		if err := filtering.ValidateDomainPattern(pattern); err != nil {
			return fmt.Errorf("invalid TLS SNI selector at index %d: %w", i, err)
		}
	}
	for _, field := range []struct {
		name     string
		patterns []string
		validate func(string) error
	}{
		{"JA3", c.JA3Hashes, filtering.ValidateJA3Pattern},
		{"JA3S", c.JA3SHashes, filtering.ValidateJA3SPattern},
		{"JA4", c.JA4Fingerprints, filtering.ValidateJA4Pattern},
	} {
		for i, pattern := range field.patterns {
			if err := field.validate(pattern); err != nil {
				return fmt.Errorf("invalid TLS %s selector at index %d: %w", field.name, i, err)
			}
		}
	}
	return nil
}

// ValidateConfiguredContentFilter checks resolved selectors before capture/output.
func ValidateConfiguredContentFilter() error {
	return contentFilterConfigFromViper(viper.GetViper()).Validate()
}

func contentFilterConfigFromViper(v *viper.Viper) ContentFilterConfig {
	config := ContentFilterConfig{}

	// SNI pattern
	if pattern := v.GetString("tls.sni_pattern"); pattern != "" {
		config.SNIPatterns = []string{pattern}
	}
	if patterns := v.GetStringSlice("tls.sni_patterns"); len(patterns) > 0 {
		config.SNIPatterns = append(config.SNIPatterns, patterns...)
	}

	// JA3 hashes
	if hash := v.GetString("tls.ja3"); hash != "" {
		config.JA3Hashes = []string{hash}
	}
	if hashes := v.GetStringSlice("tls.ja3_hashes"); len(hashes) > 0 {
		config.JA3Hashes = append(config.JA3Hashes, hashes...)
	}

	// JA3S hashes
	if hash := v.GetString("tls.ja3s"); hash != "" {
		config.JA3SHashes = []string{hash}
	}
	if hashes := v.GetStringSlice("tls.ja3s_hashes"); len(hashes) > 0 {
		config.JA3SHashes = append(config.JA3SHashes, hashes...)
	}

	// JA4 fingerprints
	if fp := v.GetString("tls.ja4"); fp != "" {
		config.JA4Fingerprints = []string{fp}
	}
	if fps := v.GetStringSlice("tls.ja4_fingerprints"); len(fps) > 0 {
		config.JA4Fingerprints = append(config.JA4Fingerprints, fps...)
	}

	return config
}
