package ahocorasick

import (
	"fmt"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/stretchr/testify/require"
)

func TestMatcherAlgorithmsFoldOnlyASCIIBytes(t *testing.T) {
	cases := []struct {
		name, pattern string
		input         []byte
		want          bool
	}{
		{"ASCII", "ALICE", []byte("alice"), true},
		{"non ASCII exact", "ÄLICE", []byte("Älice"), true},
		{"non ASCII case differs", "ÄLICE", []byte("älice"), false},
		{"Kelvin byte identity", "K", []byte("K"), true},
		{"Kelvin cannot become ASCII", "K", []byte("K"), false},
		{"ASCII cannot become Kelvin", "K", []byte("k"), false},
		{"invalid UTF8 preserved", string([]byte{0xff, 'A', 0x80, '*'}), []byte{0xff, 'a', 0x80, '*'}, true},
		{"invalid UTF8 cannot become replacement rune", string([]byte{0xff, 'A'}), []byte("�a"), false},
	}
	for _, tc := range cases {
		for _, kind := range []filtering.PatternType{PatternTypeContains, PatternTypePrefix, PatternTypeSuffix} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, kind), func(t *testing.T) {
				exerciseASCIIParity(t, Pattern{ID: 7, Text: tc.pattern, Type: kind}, tc.input, tc.want, true)
			})
		}
	}
}

func TestMatcherAlgorithmsPreservePreparedLiteralStarAndNonASCII(t *testing.T) {
	for _, tc := range []struct {
		raw, input string
		want       bool
	}{
		{`\*ÄBC`, "prefix *Äbc", true},
		{`\*ÄBC`, "prefix *äbc", false},
		{`\*ÄBC`, "prefix Äbc", false},
		{`\*ÄBC*`, "*Äbc tail", true},
		{`\*ÄBC*`, "prefix *Äbc", false},
		{`*\*ÄBC`, "prefix *Äbc", true},
		{`*\*ÄBC`, "*Äbc tail", false},
	} {
		t.Run(tc.raw+"/"+tc.input, func(t *testing.T) {
			text, kind := filtering.ParsePattern(tc.raw)
			require.Contains(t, text, "*", "escaped star reaches the matcher as a literal byte")
			exerciseASCIIParity(t, Pattern{ID: 7, Text: text, Type: kind}, []byte(tc.input), tc.want, false)
		})
	}
}

// Offset comparison uses complete-input matches, where each implementation's
// existing result contract agrees. Anchored/contains match sets are tested
// independently without redefining buffered linear result offsets.
func exerciseASCIIParity(t *testing.T, pattern Pattern, input []byte, want, checkEnd bool) {
	t.Helper()
	constructors := map[string]func([]Pattern) (func([]byte) []MatchResult, error){
		"sparse": func(patterns []Pattern) (func([]byte) []MatchResult, error) {
			m, err := NewBuilder().Build(patterns)
			if err != nil {
				return nil, err
			}
			return m.Match, nil
		},
		"dense": func(patterns []Pattern) (func([]byte) []MatchResult, error) {
			m := NewDenseAhoCorasick()
			err := m.Build(patterns)
			return m.Match, err
		},
		"multimode": func(patterns []Pattern) (func([]byte) []MatchResult, error) {
			m := NewMultiModeAC()
			err := m.Build(patterns)
			return m.Match, err
		},
	}
	for _, algorithm := range []Algorithm{AlgorithmLinear, AlgorithmAhoCorasick, AlgorithmAuto} {
		constructors["buffered/"+string(algorithm)] = func(patterns []Pattern) (func([]byte) []MatchResult, error) {
			m := NewBufferedMatcherWithAlgorithm(algorithm)
			err := m.UpdatePatternsSync(patterns)
			return m.Match, err
		}
	}
	constructors["buffered/auto large"] = func(patterns []Pattern) (func([]byte) []MatchResult, error) {
		for i := 0; i < 100; i++ {
			patterns = append(patterns, Pattern{ID: 100 + i, Text: fmt.Sprintf("not-the-input-%d", i), Type: PatternTypeContains})
		}
		m := NewBufferedMatcherWithAlgorithm(AlgorithmAuto)
		err := m.UpdatePatternsSync(patterns)
		return m.Match, err
	}
	for name, construct := range constructors {
		t.Run(name, func(t *testing.T) {
			match, err := construct([]Pattern{pattern})
			require.NoError(t, err)
			before := append([]byte(nil), input...)
			results := match(input)
			require.Equal(t, string(before), string(input), "matching cannot mutate captured bytes")
			if !want {
				require.Empty(t, results)
				return
			}
			require.Len(t, results, 1)
			require.Equal(t, pattern.ID, results[0].PatternID)
			require.Zero(t, results[0].PatternIndex)
			if checkEnd {
				require.Equal(t, len(input), results[0].Offset, "offset remains in original byte coordinates")
			}
		})
	}
}
