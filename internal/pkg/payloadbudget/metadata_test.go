package payloadbudget

import (
	"testing"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestEncodedMetadataFourthSpanCreditAndSharedOwnership(t *testing.T) {
	original, err := packetview.NewOriginalRecord(make([]byte, 10), layers.LinkTypeEthernet, gopacket.CaptureInfo{CaptureLength: 10, Length: 10}, packetview.Recipe{Version: 1})
	require.NoError(t, err)
	analysis, extra, metadata := make([]byte, 20), make([]byte, 30), make([]byte, 40)
	pool := New(100)
	credit, err := pool.TryCredit(100)
	require.NoError(t, err)
	first, err := credit.AcquireWithMetadata(original, analysis, extra, metadata)
	require.NoError(t, err)
	second, err := credit.AcquireWithMetadata(original, analysis, extra, metadata)
	require.NoError(t, err)
	credit.Close()
	require.EqualValues(t, 100, pool.Snapshot().Bytes)
	require.EqualValues(t, 4, pool.Snapshot().Allocations)
	_, err = pool.TryAcquireWithMetadata(original, analysis, extra, make([]byte, 1))
	require.ErrorIs(t, err, ErrFull)
	require.EqualValues(t, 100, pool.Snapshot().Bytes, "failed metadata admission has no partial reservation")
	first.Release()
	first.Release()
	require.EqualValues(t, 100, pool.Snapshot().Bytes, "the sibling still owns every shared span")
	second.Release()
	require.Equal(t, Snapshot{Limit: 100}, pool.Snapshot())
}

func TestEncodedMetadataOverlapCountsOnlyRetainedUnion(t *testing.T) {
	backing := make([]byte, 100)
	pool := New(100)
	first, err := pool.TryAcquireWithMetadata(nil, backing[:40], backing[20:60], backing[50:80])
	require.NoError(t, err)
	require.EqualValues(t, 80, pool.Snapshot().Bytes)
	second, err := pool.TryAcquireWithMetadata(nil, backing[70:90], nil, backing[80:])
	require.NoError(t, err)
	require.EqualValues(t, 100, pool.Snapshot().Bytes)
	first.Release()
	require.EqualValues(t, 100, pool.Snapshot().Bytes, "merged retained extents survive until their last alias retires")
	second.Release()
	require.Zero(t, pool.Snapshot().Bytes)
}
