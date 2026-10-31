package observationscope

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestScopeRetainedTextBytesWithoutDecoding(t *testing.T) {
	facts := completeFacts(t)
	scope, err := New(facts)
	require.NoError(t, err)
	expected := len(facts.NodeID) + len(facts.ProducerSessionID) + len(facts.CaptureEpoch) + len(facts.InterfaceName) + len(facts.InputFile) + 2*vlanLayerBytes + vxlanLayerBytes + espLayerBytes
	require.Equal(t, expected, scope.RetainedTextBytes())
	require.Zero(t, Scope{}.RetainedTextBytes())
	knownEmpty, err := New(Facts{EncapsulationKnown: true})
	require.NoError(t, err)
	require.Zero(t, knownEmpty.RetainedTextBytes())
	require.Zero(t, testing.AllocsPerRun(100, func() {
		if scope.RetainedTextBytes() != expected {
			panic("scope text accounting changed")
		}
	}))
	// Copies and numeric updates preserve references and their text extent.
	require.Equal(t, expected, scope.WithInterfaceIndex(42).RetainedTextBytes())
	require.Equal(t, expected, scope.WithOriginalIPv6().RetainedTextBytes())
}
