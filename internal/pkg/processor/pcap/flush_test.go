package pcap

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestFlushJoinsPriorWritesAndKeepsWriterForNextPass(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passes.pcap")
	w, err := NewWriter(path)
	require.NoError(t, err)
	w.Start(t.Context())
	t.Cleanup(w.Stop)
	for pass := byte(1); pass <= 2; pass++ {
		require.True(t, w.QueuePackets([]*data.CapturedPacket{{TimestampNs: time.Unix(100, 0).UnixNano(), CaptureLength: 1, OriginalLength: 1, LinkType: 1, Data: []byte{pass}}}))
		require.NoError(t, w.Flush(t.Context()))
		file, err := os.Open(path)
		require.NoError(t, err)
		reader, err := pcapgo.NewReader(file)
		require.NoError(t, err)
		for want := byte(1); want <= pass; want++ {
			packet, _, err := reader.ReadPacketData()
			require.NoError(t, err)
			require.Equal(t, []byte{want}, packet)
		}
		_, _, err = reader.ReadPacketData()
		require.ErrorIs(t, err, io.EOF)
		require.NoError(t, file.Close())
	}
	w.Stop()
	require.ErrorContains(t, w.Flush(t.Context()), "not active")
}

func TestFlushReportsWriteAndSyncFailure(t *testing.T) {
	w, err := NewWriter(filepath.Join(t.TempDir(), "closed.pcap"))
	require.NoError(t, err)
	w.Start(t.Context())
	t.Cleanup(w.Stop)
	require.NoError(t, w.file.Close())
	require.True(t, w.QueuePackets([]*data.CapturedPacket{{TimestampNs: time.Unix(100, 0).UnixNano(), CaptureLength: 1, OriginalLength: 1, LinkType: 1, Data: []byte{1}}}))
	err = w.Flush(t.Context())
	require.ErrorContains(t, err, "write errors")
	require.ErrorContains(t, err, "sync PCAP output")
}

func TestFlushCanceledAdmissionDoesNotBlockWriterOwner(t *testing.T) {
	w := &Writer{started: true, writeQueue: make(chan writeRequest, 1)}
	w.writeQueue <- writeRequest{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, w.Flush(ctx), context.Canceled)
	require.True(t, w.stateMu.TryLock())
	w.stateMu.Unlock()
}
