package hunter

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestPacketViewRegistrationReplacementFencesOldStream(t *testing.T) {
	m := NewManager("processor", 4, nil)
	_, _, err := m.Register("edge", "host", nil, nil, ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, PacketViewProfile: 1})
	require.NoError(t, err)
	old, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	require.EqualValues(t, 1, old.PacketViewProfile())
	_, _, err = m.Register("edge", "invalid", nil, nil, ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, PacketViewProfile: 2})
	require.ErrorIs(t, err, packetwire.ErrInvalidPacketViewProfile)
	require.True(t, m.ValidatePacketStream("edge", old))
	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	require.False(t, m.ValidatePacketStream("edge", old))
	fresh, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	require.Zero(t, fresh.PacketViewProfile())
	require.EqualValues(t, 1, old.PacketViewProfile())
}
