package payloadbudget

import (
	"context"
	"fmt"
	"math"
	"sync"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestOriginalSubsliceAndIndependentRewriteHaveExactOwnership(t *testing.T) {
	original, err := packetview.NewOriginalRecord(make([]byte, 100), layers.LinkTypeEthernet, gopacket.CaptureInfo{CaptureLength: 100, Length: 100}, packetview.Recipe{Version: 1})
	require.NoError(t, err)
	pool := New(150)
	first, err := pool.TryAcquire(original, original.Data()[30:80])
	require.NoError(t, err)
	second, err := pool.TryAcquire(original, original.Data()[30:80])
	require.NoError(t, err)
	require.EqualValues(t, 100, pool.Snapshot().Bytes)
	require.EqualValues(t, 1, pool.Snapshot().Allocations)
	rewrite := make([]byte, 50)
	third, err := pool.TryAcquire(original, rewrite)
	require.NoError(t, err)
	require.EqualValues(t, 150, pool.Snapshot().Bytes)
	_, err = pool.TryAcquire(nil, []byte{1})
	require.ErrorIs(t, err, ErrFull)
	first.Release()
	first.Release()
	second.Release()
	require.EqualValues(t, 150, pool.Snapshot().Bytes, "rewrite owner still retains original")
	third.Release()
	require.Zero(t, pool.Snapshot().Bytes)
	require.Zero(t, pool.Snapshot().Allocations)
}
func TestPoolConcurrentRefsAndNoHistoricalRegistry(t *testing.T) {
	pool := New(64)
	data := make([]byte, 64)
	base, err := pool.TryAcquire(nil, data)
	require.NoError(t, err)
	var workers sync.WaitGroup
	for range 32 {
		workers.Go(func() {
			for range 100 {
				lease, err := pool.TryAcquire(nil, data)
				if err != nil {
					t.Error(err)
					return
				}
				lease.Release()
				lease.Release()
			}
		})
	}
	workers.Wait()
	require.EqualValues(t, 64, pool.Snapshot().Bytes)
	base.Release()
	for range 1000 {
		lease, err := pool.TryAcquire(nil, make([]byte, 64))
		require.NoError(t, err)
		lease.Release()
	}
	require.Equal(t, Snapshot{Limit: 64}, pool.Snapshot())
}
func TestCreditTransfersWithoutSecondAdmissionAndReturnsSurplus(t *testing.T) {
	pool := New(100)
	credit, err := pool.TryCredit(100)
	require.NoError(t, err)
	data := make([]byte, 60)
	first, err := credit.Acquire(nil, data)
	require.NoError(t, err)
	second, err := credit.Acquire(nil, data)
	require.NoError(t, err)
	_, err = credit.Acquire(nil, make([]byte, 41))
	require.ErrorIs(t, err, ErrTooLarge)
	credit.Close()
	credit.Close()
	require.EqualValues(t, 60, pool.Snapshot().Bytes)
	first.Release()
	require.EqualValues(t, 60, pool.Snapshot().Bytes)
	second.Release()
	require.Zero(t, pool.Snapshot().Bytes)
	_, err = credit.Acquire(nil, data)
	require.ErrorIs(t, err, ErrClosed)
}
func TestPoolCancellationRetirementAndImpossibleBounds(t *testing.T) {
	pool := New(1)
	first, err := pool.TryAcquire(nil, []byte{1})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = pool.Acquire(ctx, nil, []byte{2})
	require.ErrorIs(t, err, context.Canceled)
	stopped := make(chan struct{})
	close(stopped)
	_, err = pool.AcquireUntil(context.Background(), nil, []byte{2}, nil, stopped)
	require.ErrorIs(t, err, ErrClosed)
	_, err = pool.TryCredit(math.MaxUint64)
	require.ErrorIs(t, err, ErrTooLarge)
	_, err = pool.TryAcquire(nil, []byte{1, 2})
	require.ErrorIs(t, err, ErrTooLarge)
	pool.CloseAdmission()
	_, err = pool.TryAcquire(nil, []byte{3})
	require.ErrorIs(t, err, ErrClosed)
	require.EqualValues(t, 1, pool.Snapshot().Bytes)
	first.Release()
	require.Zero(t, pool.Snapshot().Bytes)
}
func TestExtraFullPacketArrayIsChargedAndSharedRefsDedup(t *testing.T) {
	pool := New(20)
	data, extra := make([]byte, 10), make([]byte, 10)
	first, err := pool.TryAcquireWithExtra(nil, data, extra)
	require.NoError(t, err)
	second, err := pool.TryAcquireWithExtra(nil, data, extra)
	require.NoError(t, err)
	require.EqualValues(t, 20, pool.Snapshot().Bytes)
	first.Release()
	require.EqualValues(t, 20, pool.Snapshot().Bytes)
	second.Release()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestOverlappingViewsShareCanonicalSpanInEveryReleaseOrder(t *testing.T) {
	for _, order := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			pool := New(8)
			data := make([]byte, 8)
			first, err := pool.TryAcquire(nil, data[:4])
			require.NoError(t, err)
			second, err := pool.TryAcquire(nil, data[2:6])
			require.NoError(t, err)
			require.EqualValues(t, 6, pool.Snapshot().Bytes)
			third, err := pool.TryAcquire(nil, data)
			require.NoError(t, err)
			require.Equal(t, Snapshot{Bytes: 8, Limit: 8, Allocations: 1}, pool.Snapshot())
			leases := []*Lease{first, second, third}
			for i, index := range order {
				leases[index].Release()
				leases[index].Release()
				if i < 2 {
					require.EqualValues(t, 8, pool.Snapshot().Bytes)
				} else {
					require.Equal(t, Snapshot{Limit: 8}, pool.Snapshot())
				}
			}
			fresh, err := pool.TryAcquire(nil, data[3:5])
			require.NoError(t, err)
			require.EqualValues(t, 2, pool.Snapshot().Bytes)
			fresh.Release()
		})
	}
}
func TestBridgeMergesRootsAndOldMultiRootLeaseReleasesBothReferences(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		t.Run(fmt.Sprint(reverse), func(t *testing.T) {
			pool := New(12)
			data := make([]byte, 12)
			old, err := pool.TryAcquireWithExtra(nil, data[:3], data[9:])
			require.NoError(t, err)
			require.Equal(t, Snapshot{Bytes: 6, Limit: 12, Allocations: 2}, pool.Snapshot())
			middle, err := pool.TryAcquire(nil, data[2:10])
			require.NoError(t, err)
			require.Equal(t, Snapshot{Bytes: 12, Limit: 12, Allocations: 1}, pool.Snapshot())
			if reverse {
				middle.Release()
				require.EqualValues(t, 12, pool.Snapshot().Bytes)
				old.Release()
			} else {
				old.Release()
				require.EqualValues(t, 12, pool.Snapshot().Bytes)
				middle.Release()
			}
			require.Equal(t, Snapshot{Limit: 12}, pool.Snapshot())
		})
	}
}
func TestCreditMergesOverlapWithoutSecondFullPoolCharge(t *testing.T) {
	pool := New(8)
	data := make([]byte, 8)
	old, err := pool.TryAcquire(nil, data[:4])
	require.NoError(t, err)
	credit, err := pool.TryCredit(4)
	require.NoError(t, err)
	fresh, err := credit.Acquire(nil, data[2:])
	require.NoError(t, err)
	credit.Close()
	require.Equal(t, Snapshot{Bytes: 8, Limit: 8, Allocations: 1}, pool.Snapshot())
	old.Release()
	require.EqualValues(t, 8, pool.Snapshot().Bytes)
	fresh.Release()
	require.Equal(t, Snapshot{Limit: 8}, pool.Snapshot())
}
func TestAdjacentAndZeroLengthViewsDoNotInventSharedAllocation(t *testing.T) {
	pool := New(8)
	data := make([]byte, 8)
	first, err := pool.TryAcquire(nil, data[:4])
	require.NoError(t, err)
	second, err := pool.TryAcquire(nil, data[4:])
	require.NoError(t, err)
	zero, err := pool.TryAcquire(nil, data[2:2])
	require.NoError(t, err)
	require.Equal(t, Snapshot{Bytes: 8, Limit: 8, Allocations: 2}, pool.Snapshot())
	first.Release()
	require.EqualValues(t, 4, pool.Snapshot().Bytes)
	second.Release()
	zero.Release()
	require.Equal(t, Snapshot{Limit: 8}, pool.Snapshot())
}

func TestIntervalEndpointRepresentabilityWithoutInvalidPointers(t *testing.T) {
	maximum := ^uintptr(0)
	require.True(t, (allocationKey{address: maximum - 7, length: 7}).valid())
	require.False(t, (allocationKey{address: maximum - 7, length: 8}).valid())
	require.True(t, (allocationKey{address: maximum, length: 0}).valid())
	if uint64(maximum) < math.MaxUint64 {
		require.False(t, (allocationKey{length: math.MaxUint64}).valid())
	}
}
