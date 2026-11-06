package ahocorasick

import (
	"fmt"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/stretchr/testify/require"
)

func TestPreparedEmptyPatternsMatchAcrossAlgorithms(t *testing.T) {
	for _, kind := range []filtering.PatternType{PatternTypeContains, PatternTypePrefix, PatternTypeSuffix} {
		for _, input := range [][]byte{nil, {}, []byte("hello"), {0xff, 'A', 0x80}} {
			t.Run(fmt.Sprintf("%d/%x", kind, input), func(t *testing.T) {
				exerciseASCIIParity(t, Pattern{ID: 7, Text: "", Type: kind}, input, true, false)
			})
		}
	}
}

func TestPreparedEmptyPatternsHaveBoundedOriginalOffsets(t *testing.T) {
	patterns := []Pattern{{ID: 1, Text: "", Type: PatternTypeContains}, {ID: 2, Text: "", Type: PatternTypePrefix}, {ID: 3, Text: "", Type: PatternTypeSuffix}}
	for _, construct := range []func() Matcher{func() Matcher { return &AhoCorasick{} }, func() Matcher { return NewDenseAhoCorasick() }, func() Matcher { return NewMultiModeAC() }} {
		matcher := construct()
		require.NoError(t, matcher.Build(patterns))
		for _, input := range [][]byte{nil, []byte("unrelated bytes")} {
			require.Equal(t, []MatchResult{{PatternID: 1, PatternIndex: 0, Offset: 0}, {PatternID: 2, PatternIndex: 1, Offset: 0}, {PatternID: 3, PatternIndex: 2, Offset: len(input)}}, matcher.Match(input))
		}
		require.NoError(t, matcher.Build([]Pattern{{ID: 4, Text: "selected", Type: PatternTypeContains}}))
		require.Empty(t, matcher.Match([]byte("unrelated bytes")), "rebuilding removes old wildcard patterns")
	}
}

func TestDenseExportExposesEmptyPatternsOnceAtRoot(t *testing.T) {
	dense := NewDenseAhoCorasick()
	patterns := []Pattern{{ID: 1, Text: "", Type: PatternTypeContains}, {ID: 2, Text: "a", Type: PatternTypePrefix}, {ID: 3, Text: "", Type: PatternTypeSuffix}}
	require.NoError(t, dense.Build(patterns))
	_, _, outputs, offsets, types, lengths := dense.ExportStates()
	require.Equal(t, []int32{0, 2}, outputs[offsets[0]:offsets[1]])
	require.Equal(t, []int{0, 1, 0}, lengths)
	require.Equal(t, []filtering.PatternType{PatternTypeContains, PatternTypePrefix, PatternTypeSuffix}, types)
	for state := 1; state < dense.StateCount(); state++ {
		for _, index := range outputs[offsets[state]:offsets[state+1]] {
			require.NotZero(t, lengths[index], "empty patterns cannot multiply through failure-state outputs")
		}
	}
}
