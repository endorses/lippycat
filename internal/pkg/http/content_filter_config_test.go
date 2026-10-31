package http

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestContentFilterBodyKeywordsRequireExplicitOptIn(t *testing.T) {
	metadata := &types.HTTPMetadata{Type: "request", Path: "/ordinary", BodyPreview: "SECRET"}
	require.False(t, NewContentFilter(ContentFilterConfig{Keywords: []string{"secret"}}).Match(metadata))
	require.True(t, NewContentFilter(ContentFilterConfig{CaptureBody: true, Keywords: []string{"secret"}}).Match(metadata))
	metadata.BodyPreview, metadata.Path = "", "/secret"
	require.True(t, NewContentFilter(ContentFilterConfig{Keywords: []string{"secret"}}).Match(metadata), "header/URL keyword matching does not require body capture")
}

func TestContentFilterOwnsConfiguredPatternArrays(t *testing.T) {
	config := ContentFilterConfig{HostPatterns: []string{"api.example.test"}, URLPatterns: []string{"/selected"},
		Methods: []string{"POST"}, StatusCodes: []string{"2xx"}, UserAgentPatterns: []string{"agent"},
		ContentTypePatterns: []string{"application/json"}, Keywords: []string{"selected"}}
	filter := NewContentFilter(config)
	for _, patterns := range [][]string{config.HostPatterns, config.URLPatterns, config.Methods, config.StatusCodes, config.UserAgentPatterns, config.ContentTypePatterns, config.Keywords} {
		patterns[0] = "changed"
	}
	metadata := &types.HTTPMetadata{Type: "request", Host: "api.example.test", Path: "/selected", Method: "POST", UserAgent: "agent", ContentType: "application/json"}
	require.False(t, filter.Match(metadata), "positive status requires response evidence")
	metadata.Type, metadata.StatusCode = "response", 200
	require.True(t, filter.Match(metadata))
}
