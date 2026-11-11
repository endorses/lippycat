package sipretention

import (
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOwnerSharedClaimAndIndependentMetadataLimit(t *testing.T) {
	o := New(8, ClaimMetadataBytes+3*LeaseMetadataBytes+4)
	l, err := o.TryReserve(8, 4)
	require.NoError(t, err)
	first, err := l.Retain()
	require.NoError(t, err)
	second, err := l.Retain()
	require.NoError(t, err)
	_, err = l.Retain()
	require.ErrorIs(t, err, ErrMetadataFull)
	_, err = o.TryReserve(1, 0)
	require.ErrorIs(t, err, ErrPayloadFull)
	require.EqualValues(t, 8, o.Snapshot().PayloadBytes)
	l.Release()
	l.Release()
	first.Release()
	require.EqualValues(t, 8, o.Snapshot().PayloadBytes)
	second.Release()
	require.Zero(t, o.Snapshot().PayloadBytes)
	require.Zero(t, o.Snapshot().MetadataBytes)
	require.EqualValues(t, 1, o.Snapshot().MetadataRejected)
	require.EqualValues(t, 1, o.Snapshot().PayloadRejected)
}

func TestOwnerRefusalCountersSaturateWithoutAffectingAdmission(t *testing.T) {
	o := New(1, 1)
	o.stats.PayloadRejected = math.MaxUint64
	_, err := o.TryReserve(2, 0)
	require.ErrorIs(t, err, ErrPayloadFull)
	require.EqualValues(t, uint64(math.MaxUint64), o.Snapshot().PayloadRejected)
	require.True(t, o.Snapshot().CountersSaturated)
	require.Zero(t, o.Snapshot().PayloadBytes)
}

func TestOwnerExclusiveResizeAndRetirement(t *testing.T) {
	o := New(16, 1024)
	l, err := o.TryReserve(8, 8)
	require.NoError(t, err)
	require.NoError(t, l.Resize(12, 16))
	before := o.Snapshot()
	require.ErrorIs(t, l.Resize(17, 16), ErrPayloadFull)
	require.Equal(t, before.PayloadBytes, o.Snapshot().PayloadBytes)
	shared, err := l.Retain()
	require.NoError(t, err)
	require.ErrorIs(t, l.Resize(1, 1), ErrShared)
	o.CloseAdmission()
	_, err = o.TryReserve(0, 0)
	require.ErrorIs(t, err, ErrClosed)
	accepted, err := shared.Retain()
	require.NoError(t, err)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() { defer wg.Done(); l.Release(); shared.Release(); accepted.Release() }()
	}
	wg.Wait()
	require.Zero(t, o.Snapshot().PayloadBytes)
	require.Zero(t, o.Snapshot().MetadataBytes)
	_, err = l.Retain()
	require.ErrorIs(t, err, ErrReleased)
}

func TestParseWorkspaceBoundHonorsPureParserInputCap(t *testing.T) {
	first := make([]byte, 1<<16)
	p, m, err := ParseWorkspaceCost(first)
	require.NoError(t, err)
	p2, m2, err := ParseWorkspaceCost(append(first, make([]byte, 1<<16)...))
	require.NoError(t, err)
	require.Equal(t, p, p2)
	require.Equal(t, m, m2)
	require.Positive(t, p)
	require.Positive(t, m)
}
