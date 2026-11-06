package gpuaccel

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/ahocorasick"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/stretchr/testify/require"
)

func TestSIMDNamedAutomatonPreservesASCIIAndPreparedWildcard(t *testing.T) {
	backend := NewSIMDBackend()
	require.NoError(t, backend.Initialize(DefaultGPUConfig()))
	t.Cleanup(func() { require.NoError(t, backend.Cleanup()) })
	patterns := []ahocorasick.Pattern{
		{ID: 1, Text: "", Type: filtering.PatternTypeContains},
		{ID: 2, Text: "ÄBC*", Type: filtering.PatternTypeSuffix},
		{ID: 3, Text: "K", Type: filtering.PatternTypeContains},
	}
	require.NoError(t, backend.BuildNamedAutomaton("identity", patterns))
	inputs := [][]byte{nil, {}, []byte("prefix Äbc*"), []byte("prefix äbc*"), []byte("K"), []byte("k")}
	results, err := backend.MatchWithAutomaton("identity", inputs)
	require.NoError(t, err)
	require.Equal(t, [][]int{{1}, {1}, {1, 2}, {1}, {1}, {1, 3}}, results)
	require.NoError(t, backend.BuildNamedAutomaton("identity", nil))
	results, err = backend.MatchWithAutomaton("identity", inputs)
	require.NoError(t, err)
	for _, ids := range results {
		require.Empty(t, ids)
	}
}
