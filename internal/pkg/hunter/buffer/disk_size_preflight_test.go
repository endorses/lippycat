//go:build hunter || all

package buffer

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
)

func TestDiskWriteRejectsOversizedSerializedBatchBeforeOwnershipMutation(t *testing.T) {
	disk, err := New(Config{Dir: t.TempDir(), MaxDiskBytes: 32 << 20})
	require.NoError(t, err)
	defer func() { require.NoError(t, disk.Close()) }()
	before := disk.GetMetrics()
	require.ErrorContains(t, disk.Write(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: make([]byte, 10<<20)}}}), "batch too large")
	require.Equal(t, before, disk.GetMetrics())
	// A rejected large record must not poison the owner or consume a sequence.
	require.NoError(t, disk.Write(&data.PacketBatch{Sequence: 7, Packets: []*data.CapturedPacket{{Data: []byte{1, 2, 3}}}}))
	batch, err := disk.Read()
	require.NoError(t, err)
	require.EqualValues(t, 7, batch.Sequence)
	require.Equal(t, []byte{1, 2, 3}, batch.Packets[0].Data)
}
