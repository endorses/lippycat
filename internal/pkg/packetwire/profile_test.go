package packetwire

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPacketViewNegotiationRejectsUnknownAndCannotUpgradeLegacy(t *testing.T) {
	for _, offer := range []uint32{0, 1} {
		for _, registered := range []uint32{0, 1} {
			selected, err := NegotiatePacketViewProfile(offer, registered, OriginalPacketViewProfile)
			require.NoError(t, err)
			require.Equal(t, min(offer, registered), selected)
			validated, err := ValidatePacketViewSelection(offer, selected)
			require.NoError(t, err)
			require.Equal(t, selected, validated)
		}
	}
	_, err := ValidatePacketViewSelection(0, 1)
	require.ErrorIs(t, err, ErrInvalidPacketViewProfile)
	for _, unknown := range []uint32{2, ^uint32(0)} {
		_, err := NegotiatePacketViewProfile(unknown, 1)
		require.ErrorIs(t, err, ErrInvalidPacketViewProfile)
		_, err = NegotiatePacketViewProfile(1, unknown)
		require.ErrorIs(t, err, ErrInvalidPacketViewProfile)
		_, err = ValidatePacketViewSelection(1, unknown)
		require.ErrorIs(t, err, ErrInvalidPacketViewProfile)
	}
	require.Zero(t, PeerPacketViewProfile(struct{}{}))
}
