package packetwire

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type selectedPeer uint32

func (p selectedPeer) RawLinkTypeBits() uint32 { return uint32(p) }

func TestLinkTypeWidthContract(t *testing.T) {
	for _, offered := range []uint32{0, 8, 32} {
		for _, selected := range []uint32{0, 8, 32} {
			got, err := ValidateLinkTypeSelection(offered, selected)
			if offered != 32 && selected == 32 {
				require.ErrorIs(t, err, ErrInvalidLinkTypeBits)
			} else {
				require.NoError(t, err)
				want := uint32(8)
				if selected == 32 {
					want = 32
				}
				require.Equal(t, want, got)
				wire := WireLinkTypeSelection(offered, got)
				if offered == 0 {
					require.Zero(t, wire)
				} else {
					require.Equal(t, got, wire)
				}
			}
		}
	}
	for _, invalid := range []uint32{1, 16, 64, ^uint32(0)} {
		_, err := NormalizeLinkTypeBits(invalid)
		require.ErrorIs(t, err, ErrInvalidLinkTypeBits)
		_, err = NegotiateLinkTypeBits(8, invalid)
		require.ErrorIs(t, err, ErrInvalidLinkTypeBits)
		_, err = ValidateLinkTypeSelection(invalid, 8)
		require.ErrorIs(t, err, ErrInvalidLinkTypeBits)
		_, err = ValidateLinkTypeSelection(32, invalid)
		require.ErrorIs(t, err, ErrInvalidLinkTypeBits)
		require.ErrorIs(t, ValidateBatchLinkTypes(nil, invalid), ErrInvalidLinkTypeBits)
	}
	got, err := NegotiateLinkTypeBits(32, 32, 8, 32)
	require.NoError(t, err)
	require.EqualValues(t, 8, got)
	got, err = NegotiateLinkTypeBits(32, 32, 0)
	require.NoError(t, err)
	require.EqualValues(t, 8, got)
	got, err = NegotiateLinkTypeBits(32, 32, 32)
	require.NoError(t, err)
	require.EqualValues(t, 32, got)
	require.EqualValues(t, 8, PeerLinkTypeBits(nil))
	require.EqualValues(t, 8, PeerLinkTypeBits(struct{}{}))
	require.EqualValues(t, 32, PeerLinkTypeBits(selectedPeer(32)))
	require.EqualValues(t, 16, PeerLinkTypeBits(selectedPeer(16)), "validation must reject invalid optional-peer claims")
}

func TestLinkTypeWidthValidationDoesNotMutateBatch(t *testing.T) {
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{nil, {LinkType: 1, Data: []byte("legacy")}, {LinkType: 276, Data: []byte("cooked")}, {LinkType: ^uint32(0), Data: []byte("opaque")}}}
	before := proto.Clone(batch)
	for _, width := range []uint32{0, 8} {
		require.ErrorIs(t, ValidateBatchLinkTypes(batch, width), ErrWideLinkTypeUnsupported)
		require.True(t, proto.Equal(before, batch))
	}
	require.NoError(t, ValidateBatchLinkTypes(batch, 32))
	require.True(t, proto.Equal(before, batch))
	require.ErrorIs(t, ValidateLegacyLinkTypes(batch), ErrWideLinkTypeUnsupported)
	require.NoError(t, ValidateBatchLinkTypes(nil, 32))
}
