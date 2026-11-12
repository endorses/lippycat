package pipeline

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/stretchr/testify/require"
)

func TestEnvelopeMetadataPayloadRefusalAndIndependentSiblingRelease(t *testing.T) {
	pool := payloadbudget.New(30)
	data := make([]byte, 10)
	first := &PacketEnvelope{Data: data, Metadata: &Metadata{Payload: make([]byte, 10)}}
	second := &PacketEnvelope{Data: data, Metadata: &Metadata{Payload: make([]byte, 10)}}
	require.NoError(t, first.ReserveForwardingPayload(pool))
	require.NoError(t, second.ReserveForwardingPayload(pool))
	require.EqualValues(t, 30, pool.Snapshot().Bytes)
	rejected := &PacketEnvelope{Data: data, Metadata: &Metadata{Payload: []byte{1}}}
	require.ErrorIs(t, rejected.ReserveForwardingPayload(pool), payloadbudget.ErrFull)
	rejected.ReleaseForwardingPayload()
	first.ReleaseForwardingPayload()
	require.EqualValues(t, 20, pool.Snapshot().Bytes, "independent sibling metadata remains charged")
	first.ReleaseForwardingPayload()
	require.EqualValues(t, 20, pool.Snapshot().Bytes)
	second.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
	oversized := &PacketEnvelope{Data: []byte{1}, Metadata: &Metadata{Payload: make([]byte, 31)}}
	require.ErrorIs(t, oversized.ReserveForwardingPayload(pool), payloadbudget.ErrTooLarge, "tiny raw packets cannot bypass the allowance with large metadata")
	oversized.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestEnvelopeMetadataAliasesRawStorageAndTransfersCredit(t *testing.T) {
	pool := payloadbudget.New(40)
	data := make([]byte, 40)
	credit, err := pool.TryCredit(40)
	require.NoError(t, err)
	first := &PacketEnvelope{Data: data, Metadata: &Metadata{Payload: data[10:30]}}
	second := &PacketEnvelope{Data: data[:10], Metadata: first.Metadata}
	require.NoError(t, first.ReserveForwardingPayloadCredit(credit))
	require.NoError(t, second.ReserveForwardingPayloadCredit(credit))
	credit.Close()
	require.EqualValues(t, 40, pool.Snapshot().Bytes)
	first.ReleaseForwardingPayload()
	require.EqualValues(t, 40, pool.Snapshot().Bytes)
	second.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}
