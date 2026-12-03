package pipeline

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/stretchr/testify/require"
)

func TestFilterAttributionSharesOnlyOwnedIDText(t *testing.T) {
	large := strings.Repeat("a", 8192)
	key, extra := large[:4], large[5:10]
	input := []string{extra, key, extra}
	p := &PacketEnvelope{
		Data: []byte{1}, LocalSelection: &LocalSelectionProof{Direct: SelectionTokenSet{key: {1}}},
		MatchedFilterIDs: input, DirectMatchedFilterIDs: input[1:2], InheritedMatchedFilterIDs: input[:1],
	}
	descriptor := uint64(unsafe.Sizeof(""))
	cost := p.LocalSelection.RetainedBytes() + 5*descriptor + uint64(len(extra))
	pool := payloadbudget.New(cost + 1)
	short := payloadbudget.New(cost)
	require.ErrorIs(t, p.ReserveForwardingPayload(short), payloadbudget.ErrTooLarge)
	require.Zero(t, short.Snapshot().Bytes)
	require.NoError(t, p.ReserveForwardingPayload(pool))
	require.Equal(t, cost, pool.ReservationSnapshot().MetadataBytes)
	require.Equal(t, input, p.MatchedFilterIDs)
	for _, list := range p.filterIDs() {
		require.Equal(t, len(list), cap(list))
	}
	for id := range p.LocalSelection.Direct {
		require.Same(t, unsafe.StringData(id), unsafe.StringData(p.DirectMatchedFilterIDs[0]))
		require.NotSame(t, unsafe.StringData(key), unsafe.StringData(id))
	}
	require.NotSame(t, unsafe.StringData(extra), unsafe.StringData(p.MatchedFilterIDs[0]))
	require.Same(t, unsafe.StringData(p.MatchedFilterIDs[0]), unsafe.StringData(p.InheritedMatchedFilterIDs[0]))
	input[0] = "changed"
	require.Equal(t, extra, p.MatchedFilterIDs[0])
	p.DirectMatchedFilterIDs = []string{}
	p.MatchedFilterIDs, p.InheritedMatchedFilterIDs = nil, nil
	require.NoError(t, p.ReconcileFilterAttribution(pool))
	require.Nil(t, p.MatchedFilterIDs)
	require.NotNil(t, p.DirectMatchedFilterIDs)
	require.Equal(t, 0, cap(p.DirectMatchedFilterIDs))
	require.Nil(t, p.InheritedMatchedFilterIDs)
	require.Equal(t, p.LocalSelection.RetainedBytes(), pool.ReservationSnapshot().MetadataBytes)
	held, err := pool.TryCredit(5*descriptor + uint64(len(extra)))
	require.NoError(t, err)
	p.InheritedMatchedFilterIDs = []string{extra}
	require.ErrorIs(t, p.ReconcileFilterAttribution(pool), payloadbudget.ErrFull)
	held.Close()
	require.NoError(t, p.ReconcileFilterAttribution(pool))
	require.Equal(t, p.LocalSelection.RetainedBytes()+descriptor+uint64(len(extra)), pool.ReservationSnapshot().MetadataBytes)
	p.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestFilterAttributionPreservesUnbudgetedStorageAndDrainsFundedProjection(t *testing.T) {
	id := strings.Repeat("external", 2)
	ids := make([]string, 0, 40)
	ids = append(ids, id)
	legacy := &PacketEnvelope{MatchedFilterIDs: ids}
	require.NoError(t, legacy.ReserveForwardingPayload(nil))
	require.Same(t, &ids[0], &legacy.MatchedFilterIDs[0])
	legacy.ReleaseForwardingPayload()

	p := &PacketEnvelope{MatchedFilterIDs: ids, InheritedMatchedFilterIDs: ids}
	pool := payloadbudget.New(2*uint64(unsafe.Sizeof("")) + uint64(len(id)))
	require.NoError(t, p.ReserveForwardingPayload(pool))
	pool.CloseAdmission()
	require.NoError(t, p.ReconcileFilterAttribution(pool))
	p.InheritedMatchedFilterIDs = nil
	require.NoError(t, p.ReconcileFilterAttribution(pool))
	p.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}
