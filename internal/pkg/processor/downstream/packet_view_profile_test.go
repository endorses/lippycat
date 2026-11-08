package downstream

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
)

func TestDownstreamPacketViewContractIsGenerationBound(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	defer m.Shutdown(time.Second)
	require.NoError(t, m.Register("relay", "127.0.0.1:1", "test", ForwardingContract{PacketViewProfile: 1}))
	before := m.Get("relay").GetForwardingContract()
	require.EqualValues(t, 1, before.PacketViewProfile)
	require.ErrorIs(t, m.Register("relay", "127.0.0.1:1", "invalid", ForwardingContract{PacketViewProfile: 2}), packetwire.ErrInvalidPacketViewProfile)
	require.Equal(t, before, m.Get("relay").GetForwardingContract())
	require.NoError(t, m.Register("relay", "127.0.0.1:1", "replacement"))
	after := m.Get("relay").GetForwardingContract()
	require.Zero(t, after.PacketViewProfile)
	require.Greater(t, after.PacketGeneration, before.PacketGeneration)
	require.EqualValues(t, 1, before.PacketViewProfile)
}
