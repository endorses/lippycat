//go:build processor || tap || all

package processor

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
)

func keylogFlushWriter(t *testing.T, dir string, failed bool) *TLSKeylogWriter {
	t.Helper()
	writer, err := NewTLSKeylogWriter(&TLSKeylogWriterConfig{OutputDir: dir, FilePattern: "flush.keys", MaxEntries: 100, SessionTTL: time.Hour})
	require.NoError(t, err)
	t.Cleanup(func() {
		err := writer.Close()
		if failed {
			require.Error(t, err)
		} else {
			require.NoError(t, err)
		}
	})
	return writer
}

func keylogFlushPacket(seed byte) *data.CapturedPacket {
	return &data.CapturedPacket{TlsKeys: &data.TLSSessionKeys{ClientRandom: createTestClientRandom(seed), PreMasterSecret: createTestSecret(seed+32, 48), TlsVersion: 0x0303}}
}

func TestKeylogFlushSynchronizesFileWithoutClosingOrResettingKeys(t *testing.T) {
	writer := keylogFlushWriter(t, t.TempDir(), false)
	first := keylogFlushPacket(1)
	writer.ProcessPacketKeys(first)
	require.NoError(t, writer.Flush(context.Background()))
	path := writer.CurrentFilePath()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(content), hex.EncodeToString(first.TlsKeys.PreMasterSecret))
	writer.ProcessPacketKeys(keylogFlushPacket(2))
	require.NoError(t, writer.Flush(nil))
	content, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, 2, strings.Count(string(content), "CLIENT_RANDOM "))
	received, written := writer.Stats()
	require.EqualValues(t, 2, received)
	require.EqualValues(t, 2, written)
	require.Equal(t, 2, writer.GetKeyStore().Size())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, writer.Flush(ctx), context.Canceled)
	require.NoError(t, writer.RotateFile())
	writer.ProcessPacketKeys(keylogFlushPacket(3))
	require.NoError(t, writer.Flush(context.Background()))
	require.NoError(t, writer.Close())
	require.ErrorIs(t, writer.Flush(context.Background()), os.ErrClosed)
	require.ErrorIs(t, writer.RotateFile(), os.ErrClosed)
	before, _ := writer.Stats()
	writer.ProcessPacketKeys(keylogFlushPacket(4))
	after, _ := writer.Stats()
	require.Equal(t, before, after, "closed admission cannot reopen the keylog output")
}

func TestKeylogFlushMemoryOnlyRemainsMemoryOnly(t *testing.T) {
	writer := keylogFlushWriter(t, "", false)
	writer.ProcessPacketKeys(keylogFlushPacket(1))
	require.NoError(t, writer.Flush(context.Background()))
	require.NoError(t, writer.RotateFile())
	require.Empty(t, writer.CurrentFilePath())
	require.Nil(t, writer.currentFile)
	require.Equal(t, 1, writer.GetKeyStore().Size())
	received, written := writer.Stats()
	require.EqualValues(t, 1, received)
	require.Zero(t, written)
}

func TestKeylogFlushRetainsDroppedOpenFailureAcrossRecoveryAndRotation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "output")
	writer := keylogFlushWriter(t, dir, true)
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.WriteFile(dir, []byte("blocked"), 0o600))
	packet := keylogFlushPacket(1)
	writer.ProcessPacketKeys(packet)
	err := writer.Flush(context.Background())
	require.ErrorContains(t, err, "open TLS keylog output")
	require.NotContains(t, err.Error(), hex.EncodeToString(packet.TlsKeys.PreMasterSecret))
	require.NotContains(t, err.Error(), hex.EncodeToString(packet.TlsKeys.ClientRandom))
	require.Equal(t, 1, writer.GetKeyStore().Size(), "file failure does not remove configured memory observations")
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.Mkdir(dir, 0o700))
	writer.ProcessPacketKeys(keylogFlushPacket(2))
	require.ErrorContains(t, writer.Flush(context.Background()), "open TLS keylog output", "a later success cannot acknowledge the earlier dropped secret")
	require.ErrorContains(t, writer.RotateFile(), "open TLS keylog output")
	require.ErrorContains(t, writer.Close(), "open TLS keylog output")
	require.ErrorContains(t, writer.Close(), "open TLS keylog output")
}

type keylogFailWriter struct{ err error }

func (w keylogFailWriter) Write([]byte) (int, error) { return 0, w.err }

func TestKeylogFlushRetainsWriteAndBufferFlushFailures(t *testing.T) {
	for _, buffered := range []bool{false, true} {
		t.Run(map[bool]string{false: "write", true: "buffer flush"}[buffered], func(t *testing.T) {
			writer := keylogFlushWriter(t, t.TempDir(), true)
			writer.mu.Lock()
			openErr := writer.ensureFileOpen()
			writer.mu.Unlock()
			require.NoError(t, openErr)
			failure := errors.New("synthetic keylog I/O failure")
			size := 1
			if buffered {
				size = 4096
			}
			writer.mu.Lock()
			writer.currentWriter = bufio.NewWriterSize(keylogFailWriter{failure}, size)
			writer.mu.Unlock()
			packet := keylogFlushPacket(1)
			writer.ProcessPacketKeys(packet)
			err := writer.Flush(context.Background())
			require.ErrorIs(t, err, failure)
			require.NotContains(t, err.Error(), hex.EncodeToString(packet.TlsKeys.PreMasterSecret))
			_, written := writer.Stats()
			require.Zero(t, written)
		})
	}
}

func TestKeylogFlushRetainsSyncFailure(t *testing.T) {
	writer := keylogFlushWriter(t, t.TempDir(), true)
	writer.ProcessPacketKeys(keylogFlushPacket(1))
	writer.mu.Lock()
	closeErr := writer.currentFile.Close()
	writer.mu.Unlock()
	require.NoError(t, closeErr)
	require.ErrorIs(t, writer.Flush(context.Background()), os.ErrClosed)
	require.ErrorIs(t, writer.Flush(context.Background()), os.ErrClosed)
}

func TestKeylogFlushRotationAndCloseAreConcurrentSafe(t *testing.T) {
	writer := keylogFlushWriter(t, t.TempDir(), false)
	var group sync.WaitGroup
	faults := make(chan error, 96)
	for worker := 0; worker < 3; worker++ {
		group.Add(1)
		go func(worker int) {
			defer group.Done()
			for i := 0; i < 16; i++ {
				switch worker {
				case 0:
					writer.ProcessPacketKeys(keylogFlushPacket(byte(i)))
				case 1:
					if err := writer.Flush(context.Background()); err != nil && !errors.Is(err, os.ErrClosed) {
						faults <- err
					}
				case 2:
					if err := writer.RotateFile(); err != nil && !errors.Is(err, os.ErrClosed) {
						faults <- err
					}
				}
			}
		}(worker)
	}
	group.Add(2)
	for i := 0; i < 2; i++ {
		go func() {
			defer group.Done()
			if err := writer.Close(); err != nil {
				faults <- err
			}
		}()
	}
	group.Wait()
	close(faults)
	for err := range faults {
		require.NoError(t, err)
	}
	require.True(t, writer.closed)
	require.Nil(t, writer.currentFile)
	require.Nil(t, writer.currentWriter)
}
