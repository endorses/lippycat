package filtering

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDomainGlobRootDotAndWholeFieldSemantics(t *testing.T) {
	for _, tc := range []struct {
		pattern, value string
		want           bool
	}{
		{"EXAMPLE.test", "example.TEST.", true},
		{"EXAMPLE.test.", "example.TEST", true},
		{"*.example.test.", "nested.www.EXAMPLE.test.", true},
		{"*.example.test", "example.test.", false},
		{"a*b*c.", "abcc.", true},
		{"example.test", "badexample.test", false},
		{"example.test", "example.test..", false},
		{"Ä.example.", "ä.example", false},
		{"Ä.Example.", "Ä.example", true},
		{".", "example.test", false},
		{".", ".", false},
		{"", "", false},
		{"*", "", false},
		{"*", ".", false},
		{"*.", "example.test.", true},
	} {
		t.Run(tc.pattern+"/"+tc.value, func(t *testing.T) {
			require.Equal(t, tc.want, MatchDomainGlob(tc.pattern, tc.value))
			require.Equal(t, tc.want, MatchAnyDomainGlob([]string{tc.pattern}, tc.value))
		})
	}
	require.False(t, MatchAnyDomainGlob(nil, "example.test"))
	require.True(t, MatchAnyDomainGlob([]string{".", "other.test", "EXAMPLE.test."}, "example.test"))
}
