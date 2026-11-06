//go:build hunter || tap || all

package filter

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestHTTPMatcherUsesCompletedMessageCanonicalViews(t *testing.T) {
	m := NewHTTPMatcher()
	m.UpdateFilters([]*management.Filter{
		{Id: "host", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "example.test", Enabled: true},
		{Id: "path", Type: management.FilterType_FILTER_HTTP_URL, Pattern: "/API*", Enabled: true},
	})
	matched, ids := m.MatchRequest("EXAMPLE.TEST.:443", "/API?q=1")
	require.True(t, matched)
	require.ElementsMatch(t, []string{"host", "path"}, ids)
	matched, ids = m.MatchURL("/api")
	require.False(t, matched, "managed URL matching preserves wire case")
	require.Empty(t, ids)
	matched, ids = m.MatchRequest("example.test", "http://different.test/API")
	require.False(t, matched, "conflicting authorities cannot authorize either positive view")
	require.Empty(t, ids)
	matched, ids = m.MatchHost("example.test:invalid")
	require.False(t, matched)
	require.Empty(t, ids)
}

func TestEmailGlobDoesNotSelectUnavailableFields(t *testing.T) {
	m := NewEmailMatcher()
	m.UpdateFilters([]*management.Filter{
		{Id: "address", Type: management.FilterType_FILTER_EMAIL_ADDRESS, Pattern: "*", Enabled: true},
		{Id: "subject", Type: management.FilterType_FILTER_EMAIL_SUBJECT, Pattern: "*", Enabled: true},
	})
	matched, ids := m.MatchEnvelope("", "", "")
	require.False(t, matched)
	require.Empty(t, ids)
	matched, ids = m.MatchEnvelope("alice@example.test", "", "")
	require.True(t, matched)
	require.Equal(t, []string{"address"}, ids)
}
