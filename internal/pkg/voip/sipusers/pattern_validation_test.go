package sipusers

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfiguredSipPatternsValidateBeforeMutation(t *testing.T) {
	ClearAll()
	t.Cleanup(ClearAll)
	require.NoError(t, AddSipUserChecked("alice", &SipUser{}))
	for _, pattern := range []string{"00", "011", "tel:abc123", "a*b", `alice\`, `al\qice`, "al\x00ice"} {
		require.Error(t, AddSipUserChecked(pattern, &SipUser{}), pattern)
		require.Len(t, parsedPatterns, 1)
		require.Len(t, sipUserMap, 1)
		require.True(t, IsSurveiled("sip:ALICE@example.test"))
	}
	for _, pattern := range []string{"tel:+491234", "SIPS:+491234@example.test", `\*31#*`} {
		require.NoError(t, AddSipUserChecked(pattern, &SipUser{}), pattern)
	}
	require.True(t, IsSurveiled("sip:*31#491234@example.test"))
}

func TestNativeNumericPatternUsesCanonicalObservedNumber(t *testing.T) {
	for _, pattern := range []string{"49*", "+49*", "0049*", "01149*", "tel:+49*", "SIPS:+49@example.test*"} {
		ClearAll()
		require.NoError(t, AddSipUserChecked(pattern, &SipUser{}), pattern)
		for _, value := range []string{"+49123456789", "0049123456789", "01149123456789"} {
			require.True(t, IsSurveiled("sip:"+value+"@example.test"), pattern+" against "+value)
		}
	}
	ClearAll()
	t.Cleanup(ClearAll)
	require.NoError(t, AddSipUserChecked("49*", &SipUser{}))
	require.False(t, IsSurveiled("sip:alice@example.test"))
}
