package filtering

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestSIPPatternDialectValidation(t *testing.T) {
	for _, pattern := range []string{"alice", "alice*", "*alice", "*alice*", "*", `\*31#*`, `*alice\*`, `al\*ice`} {
		for _, kind := range []management.FilterType{management.FilterType_FILTER_SIP_USER, management.FilterType_FILTER_SIP_URI} {
			require.NoError(t, ValidatePattern(kind, pattern), pattern)
		}
	}
	for _, pattern := range []string{"", " ", "al*ice", "**", "**alice", "alice**", `alice\`, `al\qice`, "al\x00ice", "alice\n"} {
		for _, kind := range []management.FilterType{management.FilterType_FILTER_SIP_USER, management.FilterType_FILTER_SIP_URI} {
			require.Error(t, ValidateManagedFilter(&management.Filter{Id: "sip", Enabled: true, Type: kind, Pattern: pattern}), pattern)
		}
	}
	pattern, _ := ParsePattern("al\x00ice")
	require.Equal(t, "al\x00ice", pattern, "an actual NUL cannot become a literal star")
}

func TestPatternDialectsAndASCIIIdentity(t *testing.T) {
	// Globs have whole-field stars; SIP has contains/edge syntax and a literal-star escape.
	require.NoError(t, ValidateGlobPattern("a*b*c"))
	require.Error(t, ValidateSIPPattern("a*b*c"))
	require.NoError(t, ValidateGlobPattern(`a\q?`))
	require.True(t, MatchGlob(`a\q?`, `A\Q?`))
	require.False(t, MatchGlob(`a\q?`, "aqx"))
	for _, value := range []string{"ALICE", "alice"} {
		require.True(t, Match(value, "Alice", PatternTypeContains))
	}
	require.False(t, Match("älice", "Älice", PatternTypeContains))
	require.False(t, Match("k", "K", PatternTypeContains))
	require.Error(t, ValidateGlobPattern("a\x00b"))
	require.Error(t, ValidateGlobPattern("a\nb"))
	require.Error(t, ValidateGlobPattern(string([]byte{'a', 0xff})))
	require.Error(t, ValidateSIPPattern(string([]byte{'a', 0xff})))
}

func TestPatternFileRejectsInvalidEntryWithoutPartialSelection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "patterns")
	for _, invalid := range []string{"a\x00b", "a\tb", string([]byte{'a', 0xff})} {
		require.NoError(t, os.WriteFile(path, []byte("valid.example\n"+invalid+"\n"), 0600))
		patterns, err := LoadPatternsFromFile(path)
		require.Error(t, err)
		require.Nil(t, patterns)
	}
}
