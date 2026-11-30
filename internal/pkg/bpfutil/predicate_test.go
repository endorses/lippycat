package bpfutil

import (
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestOfflineDisjunctionContainsNativeBranchReadFailure(t *testing.T) {
	policy := &Predicate{Any: []string{"ether[80] = 1", "len = 100"}}
	snapshot := policy.Clone()
	policy.Any[1] = "len = 0"
	require.False(t, policy.Equal(snapshot))
	program, err := snapshot.CompileOffline(layers.LinkTypeEthernet, 65535)
	require.NoError(t, err)
	for _, data := range [][]byte{nil, make([]byte, 24)} {
		ci := gopacket.CaptureInfo{CaptureLength: len(data), Length: 100}
		require.True(t, program.Matches(ci, data))
		ci.Length = 99
		require.False(t, program.Matches(ci, data))
	}
}
