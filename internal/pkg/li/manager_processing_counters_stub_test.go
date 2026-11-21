//go:build !li

package li

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestManagerProcessingCountersStubRemainsUnavailable(t *testing.T) {
	m := NewManager(ManagerConfig{Enabled: true}, nil)
	m.ProcessPacket(&types.PacketDisplay{}, []string{"unavailable"})
	m.Stop()
	require.Equal(t, ManagerStats{}, m.Stats())
	require.Empty(t, m.Stats().ProcessingCounterEpoch)
	require.False(t, m.Stats().ProcessingCountersSaturated)
	require.Zero(t, m.Stats().RADIUSStaleReferences)
	require.Zero(t, m.Stats().RejectedCombinations)
}
