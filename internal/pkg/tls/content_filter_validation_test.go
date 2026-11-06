//go:build cli || hunter || tap || tui || all

package tls

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestTLSContentPatternsValidateCompleteCandidate(t *testing.T) {
	const ja3 = "e7d705a3286e19ea42f587b344ee6865"
	const ja4 = "t13d1516h2_8daaf6152771_b186095e22bb"
	good := ContentFilterConfig{SNIPatterns: []string{"EXAMPLE.test."}, JA3Hashes: []string{" E7D705A3286E19EA42F587B344EE6865 "}, JA3SHashes: []string{ja3}, JA4Fingerprints: []string{ja4}}
	require.NoError(t, good.Validate())
	filter := NewContentFilter(good)
	require.True(t, filter.Match(&types.TLSMetadata{SNI: "example.TEST"}))
	require.True(t, filter.MatchJA3(ja3))
	require.True(t, filter.MatchJA4(ja4))
	require.False(t, filter.MatchJA4("T13d1516h2_8daaf6152771_b186095e22bb"))
	for _, config := range []ContentFilterConfig{
		{SNIPatterns: []string{"*.example.test", "."}},
		{SNIPatterns: []string{""}},
		{SNIPatterns: []string{"bad\x00name"}},
		{JA3Hashes: []string{ja3, "invalid"}},
		{JA3SHashes: []string{ja3, "invalid"}},
		{JA4Fingerprints: []string{ja4, "T13d1516h2_8daaf6152771_b186095e22bb"}},
	} {
		require.Error(t, config.Validate())
	}
}

func TestTLSViperPatternResolutionKeepsInvalidEntriesForValidation(t *testing.T) {
	v := viper.New()
	v.Set("tls.sni_pattern", "*.example.test.")
	v.Set("tls.sni_patterns", []string{"."})
	v.Set("tls.ja3", "e7d705a3286e19ea42f587b344ee6865")
	v.Set("tls.ja3_hashes", []string{"invalid"})
	cfg := contentFilterConfigFromViper(v)
	require.Equal(t, []string{"*.example.test.", "."}, cfg.SNIPatterns)
	require.Len(t, cfg.JA3Hashes, 2)
	require.Error(t, cfg.Validate())
}
