package filtering

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGlobWholeFieldASCIIParity(t *testing.T) {
	for _, tc := range []struct {
		name, pattern, value string
		want                 bool
	}{
		{"repeated final byte", "a*b*c", "abcc", true},
		{"repeated final segment", "*ab*ab", "ababab", true},
		{"repeated final segment with gap", "a*b*bc", "aXXbYYbcZZbc", true},
		{"suffix remains anchored", "a*b*c", "abccx", false},
		{"prefix remains anchored", "a*b*c", "xabcc", false},
		{"segments cannot overlap", "ab*ab", "ab", false},
		{"empty wildcard segments", "a**b***c", "abc", true},
		{"wildcards match empty", "***", "", true},
		{"literal cannot match empty", "*a*", "", false},
		{"empty low level pattern", "", "", true},
		{"empty pattern is not broad", "", "a", false},
		{"ASCII folding with retries", "A*B*C", "aBcc", true},
		{"non ASCII exact", "ÄBC", "Äbc", true},
		{"non ASCII is not case folded", "ÄBC", "äbc", false},
		{"Kelvin sign is not ASCII K", "K", "K", false},
		{"non ASCII wildcard equality", "Ä*BC", "Äxxbc", true},
		{"non ASCII wildcard mismatch", "Ä*BC", "äxxbc", false},
		{"question mark is literal", "a?b", "acb", false},
		{"literal question mark", "a?b", "a?b", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, MatchGlob(tc.pattern, tc.value))
			require.Equal(t, tc.want, MatchAnyGlob([]string{tc.pattern}, tc.value))
			require.Equal(t, tc.want, NewGlobMatcher([]string{tc.pattern}).Match(tc.value))
		})
	}
}

// Compare the scalar matcher and its exact-match index with an independent
// dynamic-programming oracle over all short literal/wildcard combinations.
func TestGlobMatchesWholeFieldReference(t *testing.T) {
	stringsThrough := func(alphabet string, limit int) []string {
		all, previous := []string{""}, []string{""}
		for range limit {
			var next []string
			for _, prefix := range previous {
				for i := range alphabet {
					next = append(next, prefix+alphabet[i:i+1])
				}
			}
			all = append(all, next...)
			previous = next
		}
		return all
	}
	reference := func(pattern, value string) bool {
		matched := make([]bool, len(value)+1)
		matched[0] = true
		for i := range pattern {
			next := make([]bool, len(value)+1)
			if pattern[i] == '*' {
				next[0] = matched[0]
				for j := range value {
					next[j+1] = matched[j+1] || next[j]
				}
			} else {
				for j := range value {
					next[j+1] = matched[j] && pattern[i] == value[j]
				}
			}
			matched = next
		}
		return matched[len(value)]
	}
	values := stringsThrough("ab", 4)
	for _, pattern := range stringsThrough("ab*", 4) {
		matcher := NewGlobMatcher([]string{pattern})
		for _, value := range values {
			want := reference(pattern, value)
			require.Equal(t, want, MatchGlob(pattern, value), "pattern=%q value=%q", pattern, value)
			require.Equal(t, want, matcher.Match(value), "indexed pattern=%q value=%q", pattern, value)
		}
	}
}

func TestFoldASCIIPreservesOtherBytes(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"", ""},
		{"already folded", "already folded"},
		{"AZaz-09", "azaz-09"},
		{"ÄBCK", "ÄbcK"},
		{"\xffA\x00Z", "\xffa\x00z"},
	} {
		require.Equal(t, tc.want, FoldASCII(tc.value))
	}
}
