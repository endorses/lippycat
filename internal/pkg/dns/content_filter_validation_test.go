package dns

import (
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestDNSConfiguredDomainPatternsAreValidatedWithoutDroppingAlternatives(t *testing.T) {
	v := viper.New()
	v.Set("dns.domain_pattern", "EXAMPLE.test.")
	v.Set("dns.domain_patterns", []string{"a*b*c.", "."})
	require.Equal(t, []string{"EXAMPLE.test.", "a*b*c.", "."}, configuredDomainPatterns(v))
	require.Error(t, validateDomainPatterns(configuredDomainPatterns(v)))
	require.NoError(t, validateDomainPatterns([]string{"EXAMPLE.test.", "a*b*c."}))
	for _, pattern := range []string{"", ".", "bad\nname", string([]byte{0xff})} {
		require.Error(t, validateDomainPatterns([]string{"good.test", pattern}))
	}
}
