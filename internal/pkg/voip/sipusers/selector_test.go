package sipusers

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSelectorMatchesLegacyWithoutGlobalMutation(t *testing.T) {
	ClearAll()
	t.Cleanup(ClearAll)
	for _, pattern := range []string{"alice", "ALICE*", "*lice", "*lic*", "49*", "+49*", "0049*", "01149*", "tel:+49*", `\*31#*`, "*"} {
		t.Run(pattern, func(t *testing.T) {
			ClearAll()
			require.NoError(t, AddSipUserChecked(pattern, &SipUser{}))
			selector, err := NewSelector([]string{pattern})
			require.NoError(t, err)
			for _, header := range []string{"<sip:ALICE@example.test>", "sip:bob@example.test", "sip:+491234@example.test", "sip:00491234@example.test", "sip:011491234@example.test", "sip:*31#491234@example.test", ""} {
				for _, field := range []string{"from", "to", "p-asserted-identity"} {
					// Match available identities with legacy normalization; unavailable
					// fields intentionally cannot satisfy a positive local selector.
					expected := header != "" && IsSurveiled(header)
					require.Equal(t, expected, selector.MatchHeaders(map[string]string{field: header}))
				}
			}
			require.Len(t, sipUserMap, 1)
		})
	}
}

func TestSelectorOwnsPatternsAndIsConcurrent(t *testing.T) {
	ClearAll()
	t.Cleanup(ClearAll)
	patterns := []string{"alice"}
	first, err := NewSelector(patterns)
	require.NoError(t, err)
	patterns[0] = "bob"
	second, err := NewSelector(patterns)
	require.NoError(t, err)
	require.False(t, HasSurveiled())
	headers := map[string]string{"from": "sip:alice@example.test"}
	require.True(t, first.MatchHeaders(headers))
	require.False(t, second.MatchHeaders(headers))
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if !first.MatchHeaders(headers) {
					t.Error("immutable selector lost match")
				}
			}
		}()
	}
	wg.Wait()
	var empty *Selector
	require.False(t, empty.Configured())
	require.True(t, empty.MatchHeaders(nil))
	unconfigured, err := NewSelector(nil)
	require.NoError(t, err)
	require.False(t, unconfigured.Configured())
	require.True(t, unconfigured.MatchHeaders(nil))
	for _, value := range []string{"", "00", "tel:abc", "a*b", "private\nvalue", string([]byte{0xff})} {
		_, err := NewSelector([]string{value})
		require.Error(t, err)
		require.EqualError(t, err, "invalid SIP user selector")
	}
}

func TestSelectorWildcardRequiresAvailableIdentity(t *testing.T) {
	selector, err := NewSelector([]string{"*"})
	require.NoError(t, err)
	for _, headers := range []map[string]string{
		nil, {}, {"from": "", "to": "", "p-asserted-identity": ""},
		{"from": "<sip:@example.test>"}, {"to": "sip:example.test"}, {"from": " "},
	} {
		require.False(t, selector.MatchHeaders(headers))
	}
	for _, field := range []string{"from", "to", "p-asserted-identity"} {
		require.True(t, selector.MatchHeaders(map[string]string{field: "<sip:alice@example.test>"}))
	}
}
