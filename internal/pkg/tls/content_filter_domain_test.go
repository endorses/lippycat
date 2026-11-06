//go:build cli || hunter || tap || tui || all

package tls

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestLocalSNISelectionUsesDomainGlobSemantics(t *testing.T) {
	for _, tc := range []struct {
		pattern, hostname string
		want              bool
	}{
		{"EXAMPLE.test.", "example.TEST", true},
		{"example.test", "EXAMPLE.test.", true},
		{"*.example.test.", "one.two.example.test.", true},
		{"*.example.test", "example.test.", false},
		{"a*b*c.", "abcc.", true},
		{"Ä.example.", "ä.example", false},
		{".", ".", false},
		{"*", ".", false},
	} {
		t.Run(tc.pattern+"/"+tc.hostname, func(t *testing.T) {
			filter := NewContentFilter(ContentFilterConfig{SNIPatterns: []string{tc.pattern}})
			require.Equal(t, tc.want, filter.MatchSNI(tc.hostname))
			require.Equal(t, tc.want, filter.Match(&types.TLSMetadata{SNI: tc.hostname}))
		})
	}
}
