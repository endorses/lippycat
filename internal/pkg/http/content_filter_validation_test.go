package http

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestHTTPContentSelectionRejectsInvalidPatterns(t *testing.T) {
	for _, config := range []ContentFilterConfig{
		{HostPatterns: []string{"good.test", "."}},
		{HostPatterns: []string{"https://example.test"}},
		{HostPatterns: []string{"example.test:invalid"}},
		{URLPatterns: []string{"/good", "/bad%zz"}},
		{URLPatterns: []string{"https://example.test/path"}},
		{UserAgentPatterns: []string{"agent", ""}},
		{ContentTypePatterns: []string{"text/*", "bad\nvalue"}},
		{Keywords: []string{"selected", string([]byte{0xff})}},
	} {
		require.Error(t, config.Validate())
	}
	require.NoError(t, (ContentFilterConfig{}).Validate())
	require.NoError(t, (ContentFilterConfig{HostPatterns: []string{"[2001:db8::1]:443", "*.example.test."}, URLPatterns: []string{"/PRIVATE?q=CASE"}, UserAgentPatterns: []string{`agent\?*`}}).Validate())
}

func TestHTTPViperSinglePatternsReachValidationAndNativeFilter(t *testing.T) {
	v := viper.New()
	v.Set("http.host_pattern", "EXAMPLE.test.")
	v.Set("http.host_patterns", []string{"file.test"})
	v.Set("http.path_pattern", "/PRIVATE?q=CASE")
	config := contentFilterConfigFromViper(v)
	require.Equal(t, []string{"EXAMPLE.test.", "file.test"}, config.HostPatterns)
	require.Equal(t, []string{"/PRIVATE?q=CASE"}, config.URLPatterns)
	require.NoError(t, config.Validate())
	filter := NewContentFilter(config)
	require.True(t, filter.Match(&types.HTTPMetadata{Host: "example.TEST", Path: "/private", QueryString: "q=case"}), "local URL matching retains its existing case-insensitive semantics")
	require.False(t, filter.Match(&types.HTTPMetadata{Host: "other.test", Path: "/private", QueryString: "q=case"}), "the single --host selector is not discarded")
	v.Set("http.path_pattern", "/private%zz")
	require.Error(t, contentFilterConfigFromViper(v).Validate())
}
