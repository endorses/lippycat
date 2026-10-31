package http

import (
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestHTTPContentSelectionCanonicalViewsAndAvailability(t *testing.T) {
	host := NewContentFilter(ContentFilterConfig{HostPatterns: []string{"EXAMPLE.test"}})
	require.True(t, host.Match(&types.HTTPMetadata{Host: "example.TEST.:8080"}))
	require.False(t, host.Match(&types.HTTPMetadata{Host: "example.test", Path: "http://different.test/path"}))
	path := NewContentFilter(ContentFilterConfig{URLPatterns: []string{"/PRIVATE?q=CASE"}})
	require.True(t, path.Match(&types.HTTPMetadata{Path: "http://example.test/Private", QueryString: "q=Case"}), "local URL filters preserve their established case-insensitive contract")
	require.False(t, MatchSelectionURL("/PRIVATE?q=CASE", &types.HTTPMetadata{Path: "/Private", QueryString: "q=Case"}, false), "remote path predicates preserve wire case")
	for _, cfg := range []ContentFilterConfig{
		{HostPatterns: []string{"*"}}, {URLPatterns: []string{"*"}}, {Methods: []string{"HEAD"}},
		{StatusCodes: []string{"200"}}, {UserAgentPatterns: []string{"*"}}, {ContentTypePatterns: []string{"*"}},
	} {
		filter := NewContentFilter(cfg)
		require.False(t, filter.Match(&types.HTTPMetadata{}))
		require.False(t, filter.Match(nil))
	}
	method := NewContentFilter(ContentFilterConfig{Methods: []string{"HEAD"}})
	require.True(t, method.Match(&types.HTTPMetadata{Type: "response", Method: "HEAD", CorrelatedResponse: true}))
	require.False(t, method.Match(&types.HTTPMetadata{Type: "response"}))
	status := NewContentFilter(ContentFilterConfig{StatusCodes: []string{"200"}})
	require.False(t, status.Match(&types.HTTPMetadata{Type: "request"}))
	require.True(t, status.Match(&types.HTTPMetadata{Type: "response", StatusCode: 200}))
}

func TestHTTPSelectionViewNoDecodeAndInvalidAuthority(t *testing.T) {
	for _, m := range []*types.HTTPMetadata{
		{Host: "user@example.test", Path: "/path"},
		{Host: "[broken]", Path: "/path"},
		{Host: "good.test", Path: "http://bad.test/path"},
	} {
		require.False(t, MatchSelectionHost("*", m))
		require.False(t, MatchSelectionURL("*", m, false))
	}
	require.True(t, MatchSelectionURL("/%2F?q=Raw", &types.HTTPMetadata{Path: "/%2F", QueryString: "q=Raw"}, false))
	require.False(t, MatchSelectionURL("//?q=Raw", &types.HTTPMetadata{Path: "/%2F", QueryString: "q=Raw"}, false))
	require.True(t, MatchSelectionURL("/?q=one", &types.HTTPMetadata{Path: "http://example.test", QueryString: "q=one"}, false))
	require.True(t, MatchSelectionURL("/?q=one", &types.HTTPMetadata{Path: "http://example.test?q=one"}, false))
	require.False(t, MatchSelectionURL("*", &types.HTTPMetadata{Path: "/bad%zz"}, false))
	require.False(t, ValidSelectionURLPattern("http://example.test/path"))
}
