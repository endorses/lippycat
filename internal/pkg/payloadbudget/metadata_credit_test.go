package payloadbudget

import (
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMetadataCreditTransfersToBackingWithoutChangingReservedTotal(t *testing.T) {
	pool := New(100)
	credit, err := pool.TryMetadataCredit(70)
	require.NoError(t, err)
	snap := pool.ReservationSnapshot()
	require.EqualValues(t, 70, snap.ReservedBytes)
	require.EqualValues(t, 70, snap.MetadataBytes)
	require.Zero(t, snap.BackingBytes)
	payload := make([]byte, 40)
	encoded, err := credit.AcquirePayload(payload)
	require.NoError(t, err)
	snap = pool.ReservationSnapshot()
	require.EqualValues(t, 70, snap.ReservedBytes)
	require.EqualValues(t, 30, snap.MetadataBytes)
	require.EqualValues(t, 40, snap.BackingBytes)
	queued, err := pool.TryAcquireWithMetadata(nil, make([]byte, 30), nil, payload)
	require.NoError(t, err)
	snap = pool.ReservationSnapshot()
	require.EqualValues(t, 100, snap.ReservedBytes)
	require.EqualValues(t, 70, snap.BackingBytes)
	require.EqualValues(t, 30, snap.MetadataBytes)
	_, err = pool.TryMetadataCredit(1)
	require.ErrorIs(t, err, ErrFull)
	encoded.Release()
	credit.Close()
	credit.Close()
	snap = pool.ReservationSnapshot()
	require.EqualValues(t, 70, snap.ReservedBytes)
	require.Zero(t, snap.MetadataBytes)
	queued.Release()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestMetadataCreditRefusalsAndClosedTransferHaveNoPartialAccounting(t *testing.T) {
	pool := New(12)
	_, err := pool.TryMetadataCredit(math.MaxUint64)
	require.ErrorIs(t, err, ErrTooLarge)
	require.Zero(t, pool.Snapshot().Bytes)
	credit, err := pool.TryMetadataCredit(8)
	require.NoError(t, err)
	_, err = pool.TryMetadataCredit(5)
	require.ErrorIs(t, err, ErrFull)
	_, err = credit.AcquirePayload(make([]byte, 9))
	require.ErrorIs(t, err, ErrTooLarge)
	require.EqualValues(t, 8, pool.ReservationSnapshot().MetadataBytes)
	pool.CloseAdmission()
	_, err = credit.AcquirePayload(make([]byte, 1))
	require.ErrorIs(t, err, ErrClosed)
	_, err = pool.TryMetadataCredit(0)
	require.ErrorIs(t, err, ErrClosed)
	credit.Close()
	require.Zero(t, pool.Snapshot().Bytes)
	var absent *Pool
	legacy, err := absent.TryMetadataCredit(10)
	require.NoError(t, err)
	require.Nil(t, legacy)
	lease, err := legacy.AcquirePayload(make([]byte, 10))
	require.NoError(t, err)
	require.Nil(t, lease)
	legacy.Close()
}

func TestMetadataCreditSnapshotsPreserveIndependentCreditSubsetsConcurrently(t *testing.T) {
	pool := New(1 << 20)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				metadata, err := pool.TryMetadataCredit(40)
				if err != nil {
					t.Error(err)
					return
				}
				disk, err := pool.TryCredit(40)
				if err != nil {
					metadata.Close()
					t.Error(err)
					return
				}
				lease, err := metadata.AcquirePayload(make([]byte, 20))
				if err != nil {
					metadata.Close()
					disk.Close()
					t.Error(err)
					return
				}
				metadata.Close()
				disk.Close()
				lease.Release()
			}
		}()
	}
	for range 1000 {
		snap := pool.ReservationSnapshot()
		require.Equal(t, snap.ReservedBytes, snap.BackingBytes+snap.DiskCreditBytes+snap.MetadataBytes)
		require.LessOrEqual(t, snap.ReservedBytes, snap.Limit)
	}
	wg.Wait()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestMetadataTransferRefundsAlreadyOwnedEncodedSpanAtomically(t *testing.T) {
	pool := New(140)
	data := make([]byte, 40)
	original, err := pool.TryAcquire(nil, data)
	require.NoError(t, err)
	credit, err := pool.TryMetadataCredit(100)
	require.NoError(t, err)
	require.EqualValues(t, 140, pool.Snapshot().Bytes)
	changed := pool.Changes()
	alias, err := credit.AcquirePayload(data)
	require.NoError(t, err)
	snap := pool.ReservationSnapshot()
	require.EqualValues(t, 100, snap.ReservedBytes)
	require.EqualValues(t, 40, snap.BackingBytes)
	require.EqualValues(t, 60, snap.MetadataBytes)
	select {
	case <-changed:
	default:
		t.Fatal("deduplicated refund must wake admission waiters")
	}
	original.Release()
	require.EqualValues(t, 100, pool.Snapshot().Bytes)
	alias.Release()
	credit.Close()
	require.Zero(t, pool.Snapshot().Bytes)
}
