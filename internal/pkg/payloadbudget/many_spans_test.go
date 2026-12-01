package payloadbudget

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestManySpanAdmissionIsAtomicAndDeduplicates(t *testing.T) {
	const distinct = 260
	data := make([]byte, 20)
	spans := [][]byte{data[:15], data[8:], nil}
	for range distinct {
		spans = append(spans, make([]byte, 2))
	}
	spans = append(spans, spans[3])
	size := uint64(len(data) + 2*distinct)
	const metadata = 7
	pool := New(size + metadata)
	overlap, err := pool.TryAcquire(nil, data[:12])
	require.NoError(t, err)
	blocker, err := pool.TryAcquire(nil, make([]byte, 1))
	require.NoError(t, err)
	before := pool.ReservationSnapshot()
	rejected, rejectedMetadata, err := pool.TryAcquireSpansWithMetadataCredit(spans, metadata)
	require.ErrorIs(t, err, ErrFull)
	require.Nil(t, rejected)
	require.Nil(t, rejectedMetadata)
	require.Equal(t, before, pool.ReservationSnapshot())
	_, _, err = pool.TryAcquireSpansWithMetadataCredit(spans, metadata+1)
	require.ErrorIs(t, err, ErrTooLarge)
	require.Equal(t, before, pool.ReservationSnapshot())
	blocker.Release()

	first, credit, err := pool.TryAcquireSpansWithMetadataCredit(spans, metadata)
	require.NoError(t, err)
	second, _, err := pool.TryAcquireSpansWithMetadataCredit(spans, 0)
	require.NoError(t, err)
	held := pool.ReservationSnapshot()
	require.Equal(t, size, held.BackingBytes)
	require.EqualValues(t, distinct+1, held.AllocationGroups)
	require.EqualValues(t, metadata, held.MetadataBytes)
	union, err := second.UnionBytes(data[10:])
	require.NoError(t, err)
	require.Equal(t, size, union)
	first.Release()
	first.Release()
	credit.Close()
	require.Equal(t, size, pool.Snapshot().Bytes)
	overlap.Release()
	require.Equal(t, size, pool.Snapshot().Bytes)
	second.Release()
	require.Zero(t, pool.Snapshot().Bytes)
	require.Zero(t, pool.Snapshot().Allocations)
}

func TestDiskCreditTransfersSharedManySpanBacking(t *testing.T) {
	frames := [][]byte{make([]byte, 12), make([]byte, 13), make([]byte, 14), make([]byte, 15), make([]byte, 16)}
	frames = append(frames, frames[0][1:])
	pool := New(100)
	alreadyHeld, err := pool.TryAcquire(nil, frames[0])
	require.NoError(t, err)
	credit, err := pool.TryCredit(57)
	require.NoError(t, err)
	before := pool.ReservationSnapshot()
	refused, err := credit.AcquireSpans(frames)
	require.ErrorIs(t, err, ErrTooLarge)
	require.Nil(t, refused)
	require.Equal(t, before, pool.ReservationSnapshot())
	credit.Close()

	credit, err = pool.TryCredit(80)
	require.NoError(t, err)
	retained, err := credit.AcquireSpans(frames)
	require.NoError(t, err)
	held := pool.ReservationSnapshot()
	require.EqualValues(t, 70, held.BackingBytes)
	require.EqualValues(t, 22, held.DiskCreditBytes)
	require.EqualValues(t, 5, held.AllocationGroups)
	credit.Close()
	alreadyHeld.Release()
	require.EqualValues(t, 70, pool.Snapshot().Bytes)
	retained.Release()
	require.Zero(t, pool.Snapshot().Bytes)
}
