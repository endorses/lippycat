package payloadbudget

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReservationSnapshotSeparatesCreditAndSharedBacking(t *testing.T) {
	p := New(64)
	epoch := p.ReservationSnapshot().OwnerEpoch
	require.NotEmpty(t, epoch)
	require.Equal(t, ReservationSnapshot{OwnerEpoch: epoch, Limit: 64}, p.ReservationSnapshot())
	data := make([]byte, 16)
	first, err := p.TryAcquire(nil, data)
	require.NoError(t, err)
	alias, err := p.TryAcquire(nil, data[4:12])
	require.NoError(t, err)
	credit, err := p.TryCredit(32)
	require.NoError(t, err)
	require.Equal(t, ReservationSnapshot{OwnerEpoch: epoch, ReservedBytes: 48, BackingBytes: 16, DiskCreditBytes: 32, Limit: 64, AllocationGroups: 1}, p.ReservationSnapshot())
	// Reusing existing backing consumes no credit, and does not double count.
	transferredAlias, err := credit.Acquire(nil, data)
	require.NoError(t, err)
	newData, err := credit.Acquire(nil, make([]byte, 8))
	require.NoError(t, err)
	require.Equal(t, ReservationSnapshot{OwnerEpoch: epoch, ReservedBytes: 48, BackingBytes: 24, DiskCreditBytes: 24, Limit: 64, AllocationGroups: 2}, p.ReservationSnapshot())
	credit.Close()
	credit.Close()
	require.EqualValues(t, 24, p.ReservationSnapshot().ReservedBytes)
	first.Release()
	alias.Release()
	transferredAlias.Release()
	newData.Release()
	p.CloseAdmission()
	require.Equal(t, ReservationSnapshot{OwnerEpoch: epoch, Limit: 64}, p.ReservationSnapshot())
	require.NotEqual(t, epoch, New(64).OwnerEpoch())
	var absent *Pool
	require.Equal(t, ReservationSnapshot{}, absent.ReservationSnapshot())
	require.Empty(t, (&Pool{}).ReservationSnapshot().OwnerEpoch)
}

func TestReservationSnapshotConcurrentTransferRetainsExactIdentity(t *testing.T) {
	p := New(1 << 20)
	epoch := p.OwnerEpoch()
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for range 100 {
				credit, err := p.TryCredit(64)
				if err != nil {
					t.Error(err)
					return
				}
				lease, err := credit.Acquire(nil, make([]byte, 32))
				if err != nil {
					t.Error(err)
					credit.Close()
					return
				}
				credit.Close()
				lease.Release()
			}
		})
	}
	for range 1000 {
		s := p.ReservationSnapshot()
		require.Equal(t, epoch, s.OwnerEpoch)
		require.Equal(t, s.ReservedBytes, s.BackingBytes+s.DiskCreditBytes)
		require.LessOrEqual(t, s.ReservedBytes, s.Limit)
	}
	workers.Wait()
	require.Equal(t, ReservationSnapshot{OwnerEpoch: epoch, Limit: 1 << 20}, p.ReservationSnapshot())
}
