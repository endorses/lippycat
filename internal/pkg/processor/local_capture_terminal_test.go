//go:build processor || tap || all

package processor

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
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type processorTerminalCaptureFixture struct {
	path   string
	handle *pcap.Handle
	cause  error
}

func (*processorTerminalCaptureFixture) Name() string                  { return "tap-source" }
func (f *processorTerminalCaptureFixture) SetCaptureFileHandle() error { return f.SetHandle() }

func (f *processorTerminalCaptureFixture) SetHandle() error {
	if f.cause != nil {
		return f.cause
	}
	var err error
	f.handle, err = pcap.OpenOffline(f.path)
	return err
}
func (f *processorTerminalCaptureFixture) Handle() (*pcap.Handle, error) { return f.handle, nil }

type processorTerminalAttachment struct{ entered, release chan struct{} }

func (*processorTerminalAttachment) Activate() error { return nil }
func (a *processorTerminalAttachment) Close() error  { close(a.entered); <-a.release; return nil }

type processorTerminalInstaller struct{ attachment capture.PreparedFilter }

func (i processorTerminalInstaller) Prepare(context.Context, *pcap.Handle, string, string) (capture.PreparedFilter, error) {
	return i.attachment, nil
}

func TestProcessorPreservesLocalRuntimeCaptureCauseAfterCancelledCleanup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "truncated.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(f).WriteFileHeader(65535, layers.LinkTypeEthernet))
	var header [16]byte
	binary.LittleEndian.PutUint32(header[8:12], 64)
	binary.LittleEndian.PutUint32(header[12:16], 64)
	_, err = f.Write(header[:])
	require.NoError(t, err)
	_, err = f.Write([]byte{1, 2})
	require.NoError(t, err)
	require.NoError(t, f.Close())
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	attachment := &processorTerminalAttachment{entered: make(chan struct{}), release: release}
	cfg := source.DefaultLocalSourceConfig()
	cfg.BufferSize = 8
	cfg.BatchBuffer = 1
	cfg.FilterInstaller = processorTerminalInstaller{attachment}
	cfg.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&processorTerminalCaptureFixture{path: path}}
	}
	local := source.NewLocalSource(cfg)
	p, err := newTestProcessor(t, Config{ProcessorID: "tap-terminal", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	t.Cleanup(unblock)
	p.SetPacketSource(local)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- p.Start(ctx) }()
	select {
	case <-attachment.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("reader did not reach blocked cleanup")
	}
	cancel() // Processor shutdown begins before LocalSource can return its cause.
	select {
	case err := <-done:
		t.Fatalf("processor returned before local cleanup joined: %v", err)
	default:
	}
	unblock()
	select {
	case err := <-done:
		var runtimeErr *capture.RuntimeError
		require.ErrorAs(t, err, &runtimeErr)
		require.Equal(t, "read", runtimeErr.Operation)
		require.Equal(t, "tap-source", runtimeErr.Source)
		require.NotErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("processor did not finish joined shutdown")
	}
}

func TestProcessorPreservesRedactedLocalStartupCause(t *testing.T) {
	cause := errors.New("SECRET source activation error")
	cfg := source.DefaultLocalSourceConfig()
	cfg.BufferSize = 8
	cfg.BatchBuffer = 1
	cfg.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&processorTerminalCaptureFixture{cause: cause}}
	}
	p, err := newTestProcessor(t, Config{ProcessorID: "tap-startup", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	p.SetPacketSource(source.NewLocalSource(cfg))
	done := make(chan error, 1)
	go func() { done <- p.Start(t.Context()) }()
	select {
	case err := <-done:
		require.ErrorIs(t, err, cause)
		var startup *capture.StartupError
		require.ErrorAs(t, err, &startup)
		require.NotContains(t, err.Error(), "SECRET")
	case <-time.After(5 * time.Second):
		t.Fatal("processor startup failure did not return")
	}
}
