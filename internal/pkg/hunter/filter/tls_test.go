//go:build hunter || tap || all

package filter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTLSMatcherMatchesStandardJA4Fingerprint(t *testing.T) {
	const fingerprint = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	matcher := NewTLSMatcher()
	matcher.UpdateFilters([]*management.Filter{{
		Id:      "standard-ja4",
		Type:    management.FilterType_FILTER_TLS_JA4,
		Pattern: fingerprint,
		Enabled: true,
	}})

	matched, filterID := matcher.MatchJA4(fingerprint)
	assert.True(t, matched)
	assert.Equal(t, "standard-ja4", filterID)
}

func TestTLSAttributionIncludesEveryMatchingFingerprint(t *testing.T) {
	m := NewTLSMatcher()
	m.UpdateFilters([]*management.Filter{
		{Id: "sni", Type: management.FilterType_FILTER_TLS_SNI, Pattern: "example.test", Enabled: true},
		{Id: "ja3-first", Type: management.FilterType_FILTER_TLS_JA3, Pattern: "ABCD", Enabled: true},
		{Id: "ja3-second", Type: management.FilterType_FILTER_TLS_JA3, Pattern: " abcd ", Enabled: true},
		{Id: "ja3s-first", Type: management.FilterType_FILTER_TLS_JA3S, Pattern: "DCBA", Enabled: true},
		{Id: "ja3s-second", Type: management.FilterType_FILTER_TLS_JA3S, Pattern: " dcba ", Enabled: true},
		{Id: "ja4-first", Type: management.FilterType_FILTER_TLS_JA4, Pattern: "t13d_Fingerprint", Enabled: true},
		{Id: "ja4-second", Type: management.FilterType_FILTER_TLS_JA4, Pattern: " t13d_Fingerprint ", Enabled: true},
		{Id: "wrong-case", Type: management.FilterType_FILTER_TLS_JA4, Pattern: "t13d_fingerprint", Enabled: true},
	})
	matched, ids := m.MatchTLSHandshake("example.test", "abcd", "dcba", "t13d_Fingerprint")
	require.True(t, matched)
	require.ElementsMatch(t, []string{"sni", "ja3-first", "ja3-second", "ja3s-first", "ja3s-second", "ja4-first", "ja4-second"}, ids)
	m.UpdateFilters(nil)
	matched, ids = m.MatchTLSHandshake("example.test", "abcd", "dcba", "t13d_Fingerprint")
	require.False(t, matched)
	require.Empty(t, ids)
}

func TestTLSHandshakeUsesOnePolicySnapshot(t *testing.T) {
	m := NewTLSMatcher()
	policy := func(prefix string) []*management.Filter {
		return []*management.Filter{
			{Id: prefix + "-sni", Type: management.FilterType_FILTER_TLS_SNI, Pattern: "example.test", Enabled: true},
			{Id: prefix + "-fingerprint", Type: management.FilterType_FILTER_TLS_JA3, Pattern: "abcd", Enabled: true},
		}
	}
	old, next := policy("old"), policy("new")
	m.UpdateFilters(old)
	stop, exited := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(exited)
		for {
			select {
			case <-stop:
				return
			default:
				m.UpdateFilters(next)
				m.UpdateFilters(old)
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-exited })
	for range 1000 {
		matched, ids := m.MatchTLSHandshake("example.test", "abcd", "", "")
		require.True(t, matched)
		require.Len(t, ids, 2)
		require.True(t, ids[0] == "old-sni" && ids[1] == "old-fingerprint" || ids[0] == "new-sni" && ids[1] == "new-fingerprint", "mixed matcher publications: %v", ids)
	}
}
