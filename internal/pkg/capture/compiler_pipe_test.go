package capture

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type compilerPipeSource struct {
	file   *os.File
	handle *pcap.Handle
}

func (s *compilerPipeSource) Name() string    { return "idle-offline-pipe" }
func (s *compilerPipeSource) IsOffline() bool { return true }
func (s *compilerPipeSource) SetHandle() error {
	var err error
	s.handle, err = pcap.OpenOfflineFile(s.file)
	return err
}
func (s *compilerPipeSource) Handle() (*pcap.Handle, error) { return s.handle, nil }

func TestOfflineCompilerAllowsControlBeforeFirstPipeRecord(t *testing.T) {
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	stream := pcapgo.NewWriter(writer)
	require.NoError(t, stream.WriteFileHeader(65535, layers.LinkTypeEthernet))
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseRecord := func() { releaseOnce.Do(func() { close(release) }) }
	produced := make(chan error, 1)
	go func() {
		<-release
		raw := createTestPacket().Packet.Data()
		err := stream.WritePacket(gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(raw), Length: len(raw)}, raw)
		produced <- errors.Join(err, writer.Close())
	}()
	// Testing cancels t.Context before Cleanup runs. Keep this reader alive until
	// cleanup has released and joined the writer, then cancel it explicitly.
	ctx, cancel := context.WithCancel(context.Background())
	buffer := NewPacketBuffer(ctx, 8)
	source := &compilerPipeSource{file: reader}
	ready := make(chan error, 1)
	done := make(chan error, 1)
	var lease *CaptureCompilerLease
	var records atomic.Int32
	go func() {
		done <- InitWithBufferReadyChecked(ctx, []pcaptypes.PcapInterface{source}, "udp", buffer, func(_ []layers.LinkType, err error) { ready <- err }, CaptureOptions{OnOriginalRecord: func() { records.Add(1) }, OnCaptureCompilerReady: func(l *CaptureCompilerLease) error { lease = l; return nil }})
	}()
	t.Cleanup(func() {
		releaseRecord()
		if err := <-produced; err != nil && !errors.Is(err, os.ErrClosed) {
			t.Errorf("write pipe record: %v", err)
		}
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("capture idle pipe: %v", err)
		}
		buffer.Close()
		if err := reader.Close(); err != nil && !errors.Is(err, syscall.EBADF) && !errors.Is(err, os.ErrClosed) {
			t.Errorf("close transferred reader: %v", err)
		}
	})
	require.NoError(t, <-ready)
	require.NotNil(t, lease)
	compiled := make(chan error, 1)
	go func() {
		result, err := lease.Compile(t.Context(), "udp")
		if err == nil && (len(result.Sources) != 1 || result.Sources[0].LinkType != layers.LinkTypeEthernet || result.Sources[0].Snaplen != 65535) {
			err = errors.New("lost confirmed pipe source context")
		}
		compiled <- err
	}()
	select {
	case err := <-compiled:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("control compilation waited for the first pipe record")
	}
	require.Zero(t, records.Load(), "control progress must precede writer release")
	releaseRecord()
}

func TestOfflineCompilerRejectsSourceClosedDuringLease(t *testing.T) {
	closed := &atomic.Bool{}
	lease := newCaptureCompilerLease(t.Context(), "offline-generation", []captureCompilerSource{{index: 0, name: "confirmed-offline", link: layers.LinkTypeEthernet, snaplen: 4096, offline: true, closed: closed}})
	// No cursor access is needed for offline compilation after its context is
	// snapshotted. Keeping no handle here makes accidental cursor access explicit.
	result, err := lease.Compile(t.Context(), "udp")
	require.NoError(t, err)
	require.Equal(t, 4096, result.Sources[0].Snaplen)
	closed.Store(true)
	result, err = lease.Compile(t.Context(), "udp")
	require.ErrorIs(t, err, ErrCaptureCompilerExpired)
	require.Empty(t, result)
}
