package dns

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/spf13/viper"
)

func validateDomainPatterns(patterns []string) error {
	for i, pattern := range patterns {
		if err := filtering.ValidateDomainPattern(pattern); err != nil {
			return fmt.Errorf("invalid DNS domain selector at index %d: %w", i, err)
		}
	}
	return nil
}

// ValidateConfiguredContentFilter checks resolved domain selectors before capture/output.
func ValidateConfiguredContentFilter() error {
	return validateDomainPatterns(configuredDomainPatterns(viper.GetViper()))
}

func configuredDomainPatterns(v *viper.Viper) []string {
	var patterns []string
	if pattern := v.GetString("dns.domain_pattern"); pattern != "" {
		patterns = append(patterns, pattern)
	}
	return append(patterns, v.GetStringSlice("dns.domain_patterns")...)
}
