package payloadbudget

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUnionBytesOverlappingViews(t *testing.T) {
	backing := make([]byte, 16)
	independent := make([]byte, 7)
	for _, arrays := range [][][]byte{
		{backing[:8], backing[4:12], backing[10:], independent},
		{independent, backing, backing[2:6], backing},
	} {
		bytes, err := UnionBytes(arrays...)
		require.NoError(t, err)
		require.EqualValues(t, 23, bytes)
	}
	bytes, err := UnionBytes(backing[:2], backing[8:10])
	require.NoError(t, err)
	require.EqualValues(t, 4, bytes, "unobserved gaps are not payload")
}

func TestChangesTakenBeforeAdmissionCannotMissRelease(t *testing.T) {
	pool := New(4)
	lease, err := pool.TryAcquire(nil, make([]byte, 4))
	require.NoError(t, err)
	changed := pool.Changes()
	_, err = pool.TryAcquire(nil, make([]byte, 1))
	require.ErrorIs(t, err, ErrFull)
	lease.Release()
	select {
	case <-changed:
	default:
		t.Fatal("release notification missed")
	}
}

func TestLeaseUnionIncludesExpandedRootAfterExpanderRelease(t *testing.T) {
	pool := New(8)
	backing := make([]byte, 8)
	raw, err := pool.TryAcquire(nil, backing[:4])
	require.NoError(t, err)
	expander, err := pool.TryAcquire(nil, backing)
	require.NoError(t, err)
	expander.Release()
	bytes, err := raw.UnionBytes(make([]byte, 4))
	require.NoError(t, err)
	require.EqualValues(t, 12, bytes, "raw lease retains the complete expanded root")
	raw.Release()
	require.Zero(t, pool.Snapshot().Bytes)
}
