package filtering

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestManagedHTTPPatternsUseConcreteAuthorityAndOriginPathGrammar(t *testing.T) {
	for _, tc := range []struct {
		kind    management.FilterType
		pattern string
		valid   bool
	}{
		{management.FilterType_FILTER_HTTP_HOST, "EXAMPLE.test.:443", true},
		{management.FilterType_FILTER_HTTP_HOST, "*.example.test.", true},
		{management.FilterType_FILTER_HTTP_HOST, "[2001:db8::1]:8443", true},
		{management.FilterType_FILTER_HTTP_HOST, "a*b*c", true},
		{management.FilterType_FILTER_HTTP_HOST, "https://example.test", false},
		{management.FilterType_FILTER_HTTP_HOST, "user@example.test", false},
		{management.FilterType_FILTER_HTTP_HOST, "[invalid]", false},
		{management.FilterType_FILTER_HTTP_HOST, "example.test:named", false},
		{management.FilterType_FILTER_HTTP_HOST, "example.test:65536", false},
		{management.FilterType_FILTER_HTTP_HOST, ".", false},
		{management.FilterType_FILTER_HTTP_HOST, "example.test\x00", false},
		{management.FilterType_FILTER_HTTP_URL, "/Private?q=Case", true},
		{management.FilterType_FILTER_HTTP_URL, "/%2F*?q=Raw", true},
		{management.FilterType_FILTER_HTTP_URL, "*", true},
		{management.FilterType_FILTER_HTTP_URL, "http://example.test/path", false},
		{management.FilterType_FILTER_HTTP_URL, "relative", false},
		{management.FilterType_FILTER_HTTP_URL, "/bad%zz", false},
		{management.FilterType_FILTER_HTTP_URL, "/bad#fragment", false},
		{management.FilterType_FILTER_HTTP_URL, `/bad\escape`, false},
		{management.FilterType_FILTER_HTTP_URL, "/bad\npath", false},
	} {
		t.Run(tc.kind.String()+"/"+tc.pattern, func(t *testing.T) {
			err := ValidatePattern(tc.kind, tc.pattern)
			require.Equal(t, tc.valid, err == nil)
			candidate := &management.Filter{Id: "candidate", Type: tc.kind, Pattern: tc.pattern, Enabled: true}
			require.Equal(t, tc.valid, ValidateManagedFilter(candidate) == nil, "managed persistence must share the capture grammar")
		})
	}
}
