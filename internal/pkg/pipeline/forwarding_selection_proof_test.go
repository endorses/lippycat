package pipeline

import (
	"errors"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/stretchr/testify/require"
)

func TestBorrowedCaptureSelectionProofAndMetadataAdmissionRollback(t *testing.T) {
	pool := payloadbudget.New(12)
	proof := []byte{10, 11, 12, 13}
	envelope := &PacketEnvelope{Data: []byte{1, 2, 3}}
	envelope.BorrowCaptureSelectionProof(proof)
	require.EqualValues(t, 4, envelope.BorrowedCaptureSelectionProofBytes())
	blocked, err := pool.TryCredit(1)
	require.NoError(t, err)
	require.ErrorIs(t, envelope.ReserveForwardingPayloadAndMetadata(pool, 5, func() (*Metadata, error) {
		t.Fatal("metadata allocation must wait for the full reservation")
		return nil, nil
	}), payloadbudget.ErrFull)
	require.EqualValues(t, 1, pool.Snapshot().Bytes)
	blocked.Close()

	buildFailed := errors.New("metadata encoding failed")
	require.ErrorIs(t, envelope.ReserveForwardingPayloadAndMetadata(pool, 5, func() (*Metadata, error) {
		require.EqualValues(t, 12, pool.Snapshot().Bytes)
		return nil, buildFailed
	}), buildFailed)
	require.Zero(t, pool.Snapshot().Bytes)
	require.EqualValues(t, 4, envelope.BorrowedCaptureSelectionProofBytes())

	require.NoError(t, envelope.ReserveForwardingPayloadAndMetadata(pool, 5, func() (*Metadata, error) {
		return &Metadata{Payload: []byte{4}}, nil
	}))
	require.Zero(t, envelope.BorrowedCaptureSelectionProofBytes())
	proof[0] = 99
	require.Equal(t, []byte{10, 11, 12, 13}, envelope.CaptureSelectionProof)
	envelope.ReleaseLocalSelection()
	require.EqualValues(t, 12, pool.Snapshot().Bytes, "the sender still owns the proof copy")
	envelope.ReleaseForwardingPayload()
	envelope.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestBorrowedCaptureSelectionProofDetachesWithLegacyNilPool(t *testing.T) {
	proof := []byte{16}
	envelope := &PacketEnvelope{}
	envelope.BorrowCaptureSelectionProof(proof)
	require.NoError(t, envelope.ReserveForwardingPayload(nil))
	proof[0] = 17
	require.Equal(t, []byte{16}, envelope.CaptureSelectionProof)
}
