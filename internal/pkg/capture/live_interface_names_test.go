package capture

import (
	"strings"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/stretchr/testify/require"
)

func TestNormalizeLiveInterfaceNamesPreservesOrderAndExactNames(t *testing.T) {
	input := []string{"eth0, eth1", "any", "eth0"}
	names, err := NormalizeLiveInterfaceNames(input)
	require.NoError(t, err)
	require.Equal(t, []string{"eth0", " eth1", "any", "eth0"}, names)
	input[0] = "changed"
	require.Equal(t, "eth0", names[0], "normalization must own its output")
	names, err = NormalizeLiveInterfaceNames(nil)
	require.NoError(t, err)
	require.Nil(t, names, "separately provided sources do not invent a live device")
}

func TestNormalizeLiveInterfaceNamesRejectsInvalidIdentityAtomically(t *testing.T) {
	for _, name := range []string{"", ",eth1", "eth1,", "eth1,,eth2", "SECRET\x00device", "\xff", strings.Repeat("x", observationscope.MaxIdentifierBytes+1)} {
		names, err := NormalizeLiveInterfaceNames([]string{"valid0", name})
		require.ErrorContains(t, err, "hunter.interfaces")
		require.NotContains(t, err.Error(), "SECRET")
		require.Nil(t, names, "invalid input must not publish a partial device list")
	}
	names, err := NormalizeLiveInterfaceNames([]string{strings.Repeat("x", observationscope.MaxIdentifierBytes)})
	require.NoError(t, err)
	require.Len(t, names, 1)
}
