//go:build processor || tap || all

package processor

import (
	"context"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func flushTestManager(t *testing.T, config *PcapWriterConfig) *SessionOutputManager {
	t.Helper()
	config.Enabled = true
	config.OutputDir = t.TempDir()
	config.FilePattern = "{callid}.pcap"
	config.SyncInterval = time.Hour
	writer, err := NewPcapWriterManager(config)
	require.NoError(t, err)
	session := newSessionOutputManager(writer, nil)
	t.Cleanup(func() { require.NoError(t, session.Close()) })
	return session
}

func flushedRecords(t *testing.T, path string) [][]byte {
	t.Helper()
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	var result [][]byte
	for {
		raw, _, err := reader.ReadPacketData()
		if err == io.EOF {
			return result
		}
		require.NoError(t, err)
		result = append(result, append([]byte(nil), raw...))
	}
}

func TestCallOutputFlushKeepsSIPAndRTPWritableWithoutHooks(t *testing.T) {
	var fileHooks, callHooks atomic.Int64
	session := flushTestManager(t, &PcapWriterConfig{BufferSize: 4096, OnFileClose: func(string) { fileHooks.Add(1) }, OnCallComplete: func(CallMetadata) { callHooks.Add(1) }})
	at := time.Unix(100, 7)
	sip, rtp := []byte{1, 2, 3}, []byte{4, 5, 6, 7}
	require.NoError(t, session.WritePacket("call", "from", "to", at, sip, layers.LinkTypeEthernet, false))
	require.NoError(t, session.WritePacket("call", "from", "to", at, rtp, layers.LinkTypeEthernet, true))
	writer := session.writer.writers["call"]
	require.NoError(t, session.Flush(context.Background()))
	require.Equal(t, [][]byte{sip}, flushedRecords(t, writer.sipFilePath))
	require.Equal(t, [][]byte{rtp}, flushedRecords(t, writer.rtpFilePath))
	require.False(t, session.writer.IsFinalized("call"))
	require.False(t, writer.closed)
	require.Zero(t, fileHooks.Load())
	require.Zero(t, callHooks.Load())
	require.NoError(t, session.WritePacket("call", "from", "to", at.Add(time.Second), sip, layers.LinkTypeEthernet, false))
	require.NoError(t, session.WritePacket("call", "from", "to", at.Add(time.Second), rtp, layers.LinkTypeEthernet, true))
	require.NoError(t, session.Flush(nil))
	require.Len(t, flushedRecords(t, writer.sipFilePath), 2)
	require.Len(t, flushedRecords(t, writer.rtpFilePath), 2)
	require.Zero(t, fileHooks.Load())
	require.Zero(t, callHooks.Load())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, session.Flush(ctx), context.Canceled)
	require.NoError(t, session.Close())
	require.ErrorIs(t, session.Flush(context.Background()), errSessionOutputClosed)
}

// Closing the descriptor simulates a sync failure without relying on host disk
// pressure. Reopening it restores the same PCAP owner for normal test cleanup.
func breakFlushFile(t *testing.T, writer *CallPcapWriter) func() {
	t.Helper()
	writer.mu.Lock()
	path := writer.sipFilePath
	closeErr := writer.sipFile.Close()
	writer.mu.Unlock()
	require.NoError(t, closeErr)
	var once sync.Once
	restore := func() {
		once.Do(func() {
			file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
			require.NoError(t, err)
			writer.mu.Lock()
			writer.sipFile = file
			writer.sipWriter = pcapgo.NewWriterNanos(file)
			writer.mu.Unlock()
		})
	}
	t.Cleanup(restore)
	return restore
}

func TestCallOutputFlushReturnsSyncFailureWithoutFinalizing(t *testing.T) {
	session := flushTestManager(t, &PcapWriterConfig{})
	require.NoError(t, session.WritePacket("call", "from", "to", time.Unix(100, 0), []byte{1}, layers.LinkTypeEthernet, false))
	writer := session.writer.writers["call"]
	restore := breakFlushFile(t, writer)
	require.ErrorIs(t, session.Flush(context.Background()), os.ErrClosed)
	require.False(t, writer.closed)
	require.False(t, session.writer.IsFinalized("call"))
	restore()
	require.NoError(t, session.Flush(context.Background()))
	require.NoError(t, session.WritePacket("call", "from", "to", time.Unix(101, 0), []byte{2}, layers.LinkTypeEthernet, false))
	require.NoError(t, session.Flush(context.Background()))
	require.Equal(t, [][]byte{{1}, {2}}, flushedRecords(t, writer.sipFilePath))
}

func TestCallOutputFlushCoversDetachedFinalizerAndReentrantHook(t *testing.T) {
	session := flushTestManager(t, &PcapWriterConfig{})
	require.NoError(t, session.WritePacket("call", "from", "to", time.Unix(100, 0), []byte{1}, layers.LinkTypeEthernet, false))
	writer := session.writer.writers["call"]
	detached, release := make(chan error, 1), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	session.writer.SetBeforeFinalize(func(string, CallFinalizationReason) {
		detached <- session.Flush(context.Background())
		<-release
	})
	final := make(chan error, 1)
	go func() { _, err := session.writer.FinalizeCall("call", CallFinalizationProtocolComplete); final <- err }()
	select {
	case err := <-detached:
		require.NoError(t, err, "pre-finalization hook can reenter nonterminal Flush")
	case <-time.After(3 * time.Second):
		t.Fatal("reentrant Flush did not return")
	}
	session.writer.mu.RLock()
	_, live := session.writer.writers["call"]
	_, closing := session.writer.finalizingWriters[writer]
	session.writer.mu.RUnlock()
	require.False(t, live)
	require.True(t, closing)
	restore := breakFlushFile(t, writer)
	require.ErrorIs(t, session.Flush(context.Background()), os.ErrClosed, "detached writer must remain in the flush boundary")
	restore()
	require.NoError(t, session.Flush(context.Background()))
	unblock()
	select {
	case err := <-final:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("finalizer did not return")
	}
	session.writer.mu.RLock()
	closingCount := len(session.writer.finalizingWriters)
	session.writer.mu.RUnlock()
	require.Zero(t, closingCount)
	require.NoError(t, session.Flush(context.Background()))
}

func TestCallOutputFlushSerializesWithActivePacketWrites(t *testing.T) {
	session := flushTestManager(t, &PcapWriterConfig{})
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		for i := 0; i < 32; i++ {
			if err := session.WritePacket("call", "from", "to", time.Unix(100+int64(i), 0), []byte{byte(i)}, layers.LinkTypeEthernet, i%2 != 0); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	<-started
	for i := 0; i < 16; i++ {
		require.NoError(t, session.Flush(context.Background()))
	}
	require.NoError(t, <-done)
	require.NoError(t, session.Flush(context.Background()))
	writer := session.writer.writers["call"]
	require.Len(t, flushedRecords(t, writer.sipFilePath), 16)
	require.Len(t, flushedRecords(t, writer.rtpFilePath), 16)
	require.False(t, session.writer.IsFinalized("call"))
}

func TestCallOutputFlushRetainsDetachedResourceFailure(t *testing.T) {
	session := flushTestManager(t, &PcapWriterConfig{})
	require.NoError(t, session.WritePacket("call", "from", "to", time.Unix(100, 0), []byte{1}, layers.LinkTypeEthernet, false))
	writer := session.writer.writers["call"]
	writer.mu.Lock()
	closeErr := writer.sipFile.Close()
	writer.mu.Unlock()
	require.NoError(t, closeErr)
	_, err := session.writer.FinalizeCall("call", CallFinalizationProtocolComplete)
	require.ErrorIs(t, err, os.ErrClosed)
	require.ErrorIs(t, session.Flush(context.Background()), os.ErrClosed, "resource failure cannot disappear when detached writer is released")
	session.writer.mu.RLock()
	closingCount := len(session.writer.finalizingWriters)
	session.writer.mu.RUnlock()
	require.Zero(t, closingCount)
}
