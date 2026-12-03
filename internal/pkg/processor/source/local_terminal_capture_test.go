package source

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type terminalOfflineFixture struct{ localCaptureFixture }

func (*terminalOfflineFixture) IsOffline() bool { return true }

type terminalCaptureAttachment struct {
	entered, release chan struct{}
	later            error
}

func (*terminalCaptureAttachment) Activate() error { return nil }
func (a *terminalCaptureAttachment) Close() error  { close(a.entered); <-a.release; return a.later }

type terminalCaptureInstaller struct{ attachment capture.PreparedFilter }

func (i terminalCaptureInstaller) Prepare(context.Context, *pcap.Handle, string, string) (capture.PreparedFilter, error) {
	return i.attachment, nil
}

func terminalCapturePCAP(t *testing.T, truncated bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "capture.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(f).WriteFileHeader(65535, layers.LinkTypeEthernet))
	if truncated {
		var header [16]byte
		binary.LittleEndian.PutUint32(header[8:12], 64)
		binary.LittleEndian.PutUint32(header[12:16], 64)
		_, err = f.Write(header[:])
		require.NoError(t, err)
		_, err = f.Write([]byte{1, 2})
		require.NoError(t, err)
	}
	require.NoError(t, f.Close())
	return path
}
func waitTerminalCapture(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("capture owner did not reach barrier")
	}
}

func TestLocalTerminalCaptureReadFailurePrecedesBlockedCleanup(t *testing.T) {
	path := terminalCapturePCAP(t, true)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	later := errors.New("SECRET cleanup failure")
	attachment := &terminalCaptureAttachment{entered: make(chan struct{}), release: release, later: later}
	s := NewLocalSource(LocalSourceConfig{BufferSize: 8, BatchBuffer: 1, FilterInstaller: terminalCaptureInstaller{attachment}})
	s.config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&localCaptureFixture{path: path}}
	}
	done := make(chan error, 1)
	go func() { done <- s.Start(t.Context()) }()
	waitTerminalCapture(t, attachment.entered)
	require.ErrorIs(t, s.ctx.Err(), context.Canceled, "real failure cancels owner before attachment cleanup completes")
	select {
	case err := <-done:
		t.Fatalf("source returned before capture cleanup: %v", err)
	default:
	}
	unblock()
	err := <-done
	var runtimeErr *capture.RuntimeError
	require.ErrorAs(t, err, &runtimeErr)
	require.Equal(t, "read", runtimeErr.Operation)
	require.NotErrorIs(t, err, later, "later cleanup cannot replace the read cause")
	require.NotContains(t, err.Error(), "SECRET")
	_, open := <-s.Batches()
	require.False(t, open)
}

func TestLocalTerminalCaptureNormalOfflineEOFRetainsQueuedPackets(t *testing.T) {
	path := terminalCapturePCAP(t, false)
	packet := buildTCPFlowPacket(t, "192.0.2.1", "192.0.2.2", 41000, 80, 1)
	raw := packet.Packet.Data()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(f).WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(1, 0), CaptureLength: len(raw), Length: len(raw)}, raw))
	require.NoError(t, f.Close())
	s := NewLocalSource(LocalSourceConfig{BatchSize: 1, BatchTimeout: time.Millisecond, BufferSize: 8, BatchBuffer: 1})
	s.config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&terminalOfflineFixture{localCaptureFixture{path: path}}}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	select {
	case batch := <-s.Batches():
		require.NotNil(t, batch)
		require.Len(t, batch.Envelopes, 1)
		require.Equal(t, raw, batch.Envelopes[0].Data)
	case <-time.After(5 * time.Second):
		t.Fatal("normal EOF discarded the captured packet before batching")
	}
	waitTerminalCapture(t, s.captureDone)
	waitTerminalCapture(t, s.InitialCaptureReady())
	require.False(t, s.CaptureReady(), "joined EOF is inactive while queued output drains")
	select {
	case err := <-done:
		t.Fatalf("clean reader EOF ended external buffer ownership: %v", err)
	default:
	}
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("caller stop did not join source after EOF")
	}
}

func TestLocalTerminalCaptureStartupCausePreservedAndRedacted(t *testing.T) {
	cause := errors.New("SECRET backend failure")
	s := NewLocalSource(LocalSourceConfig{BufferSize: 8, BatchBuffer: 1})
	s.config.CaptureInterfaces = func() []pcaptypes.PcapInterface { return []pcaptypes.PcapInterface{&localCaptureFixture{err: cause}} }
	err := s.Start(t.Context())
	require.ErrorIs(t, err, cause)
	var startup *capture.StartupError
	require.ErrorAs(t, err, &startup)
	require.NotContains(t, err.Error(), "SECRET")
}

// Each restart gets a separate blocking file reader; cancellation closes only
// that generation's pipe, making the resulting EOF an intentional stop.
type terminalPipeFixture struct {
	reader, writer    *os.File
	handle            *pcap.Handle
	kernelBufferBytes int
}

func (f *terminalPipeFixture) ConfigureKernelBuffer(size int) error {
	f.kernelBufferBytes = size
	return nil
}

func (*terminalPipeFixture) Name() string                  { return "capture-pipe" }
func (f *terminalPipeFixture) SetCaptureFileHandle() error { return f.SetHandle() }

func (f *terminalPipeFixture) SetHandle() error {
	var err error
	f.handle, err = pcap.OpenOfflineFile(f.reader)
	return err
}
func (f *terminalPipeFixture) Handle() (*pcap.Handle, error) { return f.handle, nil }

type terminalPipeInstaller struct {
	fixture func() *terminalPipeFixture
	active  chan struct{}
	later   error
}

func (i terminalPipeInstaller) Prepare(ctx context.Context, _ *pcap.Handle, _, _ string) (capture.PreparedFilter, error) {
	f := i.fixture()
	closeWriter := sync.OnceFunc(func() { _ = f.writer.Close() })
	stop := context.AfterFunc(ctx, closeWriter)
	return &terminalPipeAttachment{active: i.active, close: func() { stop(); closeWriter() }, later: i.later}, nil
}

type terminalPipeAttachment struct {
	active chan struct{}
	close  func()
	later  error
}

func (a *terminalPipeAttachment) Activate() error { a.active <- struct{}{}; return nil }
func (a *terminalPipeAttachment) Close() error    { a.close(); return a.later }

func installLivePipeCapture(t *testing.T, s *LocalSource) (func() *terminalPipeFixture, chan struct{}) {
	t.Helper()
	var current *terminalPipeFixture
	active := make(chan struct{}, 1)
	s.config.FilterInstaller = terminalPipeInstaller{fixture: func() *terminalPipeFixture { return current }, active: active}
	s.config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		reader, writer, err := os.Pipe()
		if err != nil {
			panic(err)
		}
		if err := pcapgo.NewWriter(writer).WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
			panic(err)
		}
		current = &terminalPipeFixture{reader: reader, writer: writer}
		t.Cleanup(func() { _ = reader.Close(); _ = writer.Close() })
		return []pcaptypes.PcapInterface{current}
	}
	return func() *terminalPipeFixture { return current }, active
}

func TestLocalTerminalCaptureRestartAndCancelAreBenign(t *testing.T) {
	requested := 4096
	s, err := NewLocalSourceChecked(LocalSourceConfig{BPFFilter: "tcp", BufferSize: 8, BatchBuffer: 1, KernelBufferBytes: &requested})
	require.NoError(t, err)
	prepared := s.initialLanes
	require.NotNil(t, prepared)
	requested = 8192
	current, active := installLivePipeCapture(t, s)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	waitTerminalCapture(t, active)
	waitTerminalCapture(t, s.InitialCaptureReady())
	require.True(t, s.CaptureReady())
	duplicate, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{RegularCapacity: 8, PreparedLanes: prepared})
	if duplicate != nil {
		duplicate.Close()
	}
	require.ErrorContains(t, err, "already consumed", "first Start must use the storage checked at construction")
	require.Equal(t, 4096, current().kernelBufferBytes)
	first := current()
	require.NoError(t, s.SetBPFFilter("udp"))
	waitTerminalCapture(t, active)
	require.True(t, s.CaptureReady(), "successful replacement confirms a fresh generation")
	require.NotSame(t, first, current())
	require.Equal(t, 4096, current().kernelBufferBytes)
	select {
	case err := <-done:
		t.Fatalf("restart incorrectly completed source: %v", err)
	default:
	}
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("cancel did not join source")
	}
	select {
	case err := <-s.captureError:
		t.Fatalf("intentional generation stop reported failure: %v", err)
	default:
	}
}

func TestLocalTerminalCaptureCleanupFaultSurvivesCallerCancellation(t *testing.T) {
	reader, writer, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { _ = reader.Close(); _ = writer.Close() })
	require.NoError(t, pcapgo.NewWriter(writer).WriteFileHeader(65535, layers.LinkTypeEthernet))
	fixture := &terminalPipeFixture{reader: reader, writer: writer}
	active := make(chan struct{}, 1)
	later := errors.New("SECRET attachment cleanup cause")
	s := NewLocalSource(LocalSourceConfig{BufferSize: 8, BatchBuffer: 1})
	s.config.CaptureInterfaces = func() []pcaptypes.PcapInterface { return []pcaptypes.PcapInterface{fixture} }
	s.config.FilterInstaller = terminalPipeInstaller{fixture: func() *terminalPipeFixture { return fixture }, active: active, later: later}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	waitTerminalCapture(t, active)
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, later)
		var runtimeErr *capture.RuntimeError
		require.ErrorAs(t, err, &runtimeErr)
		require.Equal(t, "close socket admission", runtimeErr.Operation)
		require.NotContains(t, err.Error(), "SECRET")
	case <-time.After(5 * time.Second):
		t.Fatal("cleanup failure did not join source")
	}
}
