package packetwire

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestOfflineNegotiationIsIndependentAndCannotUpgradeAnOffer(t *testing.T) {
	for _, offered := range []uint32{0, 1} {
		for _, registered := range []uint32{0, 1} {
			selected, err := NegotiateOfflineProvenanceVersion(offered, registered, 1)
			require.NoError(t, err)
			require.Equal(t, min(offered, registered), selected)
			got, err := ValidateOfflineProvenanceSelection(offered, selected)
			require.NoError(t, err)
			require.Equal(t, selected, got)
		}
	}
	_, err := ValidateOfflineProvenanceSelection(0, 1)
	require.ErrorIs(t, err, ErrOfflineProvenanceUnsupported)
	for _, future := range []uint32{2, ^uint32(0)} {
		_, err = NegotiateOfflineProvenanceVersion(future, 1)
		require.ErrorIs(t, err, ErrOfflineProvenanceUnsupported)
		_, err = NegotiateOfflineProvenanceVersion(1, future)
		require.ErrorIs(t, err, ErrOfflineProvenanceUnsupported)
		_, err = ValidateOfflineProvenanceSelection(1, future)
		require.ErrorIs(t, err, ErrOfflineProvenanceUnsupported)
	}
	require.Zero(t, PeerOfflineProvenanceVersion(struct{}{}))
}

func TestOfflineCombinedValidationPreservesBothRepresentations(t *testing.T) {
	_, packet := offlineCodecFixture(t, time.Date(2500, 1, 1, 0, 0, 0, 123, time.UTC))
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{packet}}
	before := proto.Clone(batch)
	for _, view := range []uint32{0, 1} {
		require.ErrorIs(t, ValidateBatchRepresentations(batch, view, 0), ErrOfflineProvenanceUnsupported)
	}
	require.ErrorIs(t, ValidateBatchRepresentations(batch, 0, 1), ErrPacketViewUnsupported)
	require.NoError(t, ValidateBatchRepresentations(batch, 1, 1))
	require.True(t, proto.Equal(before, batch))
	broken := proto.Clone(batch).(*data.PacketBatch)
	broken.Packets[0].OfflineProvenance.EffectiveCapture.Timestamp.Nanoseconds = 1_000_000_000
	require.Error(t, ValidateBatchRepresentations(broken, 1, 1))
	require.True(t, proto.Equal(before, batch))
	legacy := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte{1}, LinkType: 1}}}
	require.NoError(t, ValidateBatchRepresentations(legacy, 0, 0))
	require.NoError(t, ValidateBatchRepresentations(legacy, 1, 1))
	require.Error(t, ValidateBatchRepresentations(legacy, 1, 2))
}
