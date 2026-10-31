package email

import (
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestContentFilterOwnsConfigurationPatterns(t *testing.T) {
	for _, tc := range []struct {
		name     string
		config   func([]string) ContentFilterConfig
		metadata func(string) *types.EmailMetadata
	}{
		{"sender", func(p []string) ContentFilterConfig { return ContentFilterConfig{SenderPatterns: p} }, func(s string) *types.EmailMetadata { return &types.EmailMetadata{MailFrom: s} }},
		{"recipient", func(p []string) ContentFilterConfig { return ContentFilterConfig{RecipientPatterns: p} }, func(s string) *types.EmailMetadata { return &types.EmailMetadata{RcptTo: []string{s}} }},
		{"address", func(p []string) ContentFilterConfig { return ContentFilterConfig{AddressPatterns: p} }, func(s string) *types.EmailMetadata { return &types.EmailMetadata{MailFrom: s} }},
		{"subject", func(p []string) ContentFilterConfig { return ContentFilterConfig{SubjectPatterns: p} }, func(s string) *types.EmailMetadata { return &types.EmailMetadata{Subject: s} }},
		{"keywords", func(p []string) ContentFilterConfig { return ContentFilterConfig{Keywords: p} }, func(s string) *types.EmailMetadata { return &types.EmailMetadata{BodyPreview: s} }},
		{"mailbox", func(p []string) ContentFilterConfig { return ContentFilterConfig{MailboxPatterns: p} }, func(s string) *types.EmailMetadata { return &types.EmailMetadata{IMAPMailbox: s} }},
		{"command", func(p []string) ContentFilterConfig { return ContentFilterConfig{CommandPatterns: p} }, func(s string) *types.EmailMetadata { return &types.EmailMetadata{Command: s} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			patterns := []string{"captured"}
			filter := NewContentFilter(tc.config(patterns))
			require.True(t, filter.Match(tc.metadata("captured")))
			patterns[0] = "replacement"
			require.True(t, filter.Match(tc.metadata("captured")))
			require.False(t, filter.Match(tc.metadata("replacement")))
			// Explicit replacement is how the new configuration takes effect.
			replacement := NewContentFilter(tc.config(patterns))
			require.True(t, replacement.Match(tc.metadata("replacement")))
			require.False(t, replacement.Match(tc.metadata("captured")))
		})
	}
}
