package http

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestHTTPPatternValidationAndNativeSelectionAgree(t *testing.T) {
	for _, tc := range []struct {
		pattern     string
		kind        management.FilterType
		metadata    types.HTTPMetadata
		valid, want bool
	}{
		{"EXAMPLE.test.:443", management.FilterType_FILTER_HTTP_HOST, types.HTTPMetadata{Host: "example.TEST:80"}, true, true},
		{"*.example.test:443", management.FilterType_FILTER_HTTP_HOST, types.HTTPMetadata{Host: "one.example.test.:8443"}, true, true},
		{"[2001:db8::1]:443", management.FilterType_FILTER_HTTP_HOST, types.HTTPMetadata{Host: "[2001:0db8::1]:80"}, true, true},
		{"example.test:443", management.FilterType_FILTER_HTTP_HOST, types.HTTPMetadata{Host: "other.test:443"}, true, false},
		{"example.test:named", management.FilterType_FILTER_HTTP_HOST, types.HTTPMetadata{Host: "example.test"}, false, false},
		{"example.test:65536", management.FilterType_FILTER_HTTP_HOST, types.HTTPMetadata{Host: "example.test"}, false, false},
		{"https://example.test", management.FilterType_FILTER_HTTP_HOST, types.HTTPMetadata{Host: "example.test"}, false, false},
		{"[2001:db8::1]broken", management.FilterType_FILTER_HTTP_HOST, types.HTTPMetadata{Host: "[2001:db8::1]"}, false, false},
		{"/PRIVATE?q=CASE", management.FilterType_FILTER_HTTP_URL, types.HTTPMetadata{Path: "/private", QueryString: "q=case"}, true, true},
		{"/%2f*", management.FilterType_FILTER_HTTP_URL, types.HTTPMetadata{Path: "/%2Fprivate"}, true, true},
		{"/bad%zz", management.FilterType_FILTER_HTTP_URL, types.HTTPMetadata{Path: "/bad%zz"}, false, false},
		{"http://example.test/path", management.FilterType_FILTER_HTTP_URL, types.HTTPMetadata{Host: "example.test", Path: "/path"}, false, false},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			require.Equal(t, tc.valid, filtering.ValidatePattern(tc.kind, tc.pattern) == nil)
			var config ContentFilterConfig
			var selected bool
			if tc.kind == management.FilterType_FILTER_HTTP_HOST {
				config.HostPatterns = []string{tc.pattern}
				_, valid := CanonicalSelectionHost(tc.pattern, true)
				require.Equal(t, tc.valid, valid)
				selected = MatchSelectionHost(tc.pattern, &tc.metadata)
			} else {
				config.URLPatterns = []string{tc.pattern}
				require.Equal(t, tc.valid, ValidSelectionURLPattern(tc.pattern))
				selected = MatchSelectionURL(tc.pattern, &tc.metadata, true)
			}
			require.Equal(t, tc.valid, config.Validate() == nil)
			require.Equal(t, tc.want, selected)
			require.Equal(t, tc.want, NewContentFilter(config).Match(&tc.metadata))
		})
	}
	// Internal compiled host rules retain the existing bare IPv6 representation.
	require.True(t, MatchSelectionHost("2001:db8::1", &types.HTTPMetadata{Host: "[2001:0db8::1]:443"}))
	// The shared lexical checker preserves empty observed queries without allowing
	// an empty configured origin-path selector.
	require.True(t, filtering.ValidHTTPURLText("", false))
	require.False(t, ValidSelectionURLPattern(""))
	require.False(t, MatchSelectionURL("/PRIVATE", &types.HTTPMetadata{Path: "/private"}, false), "managed paths remain case sensitive")
}
