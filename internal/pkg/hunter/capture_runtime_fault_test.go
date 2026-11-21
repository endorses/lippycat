//go:build hunter || all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/filtering"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHunterCaptureRuntimeFaultCancelsBeforeCleanupAndReturnsOriginalCause(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "truncated.pcap"))
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	// A partial packet header is accepted at open and fails only when read.
	_, err = file.Write([]byte{1, 2, 3})
	require.NoError(t, err)
	require.NoError(t, file.Close())
	h, err := New(Config{HunterID: "capture-fault", ProcessorAddr: "127.0.0.1:1", BufferSize: 8, NoFilterPolicy: "allow"})
	require.NoError(t, err)
	attachment := &lifecycleAttachment{entered: make(chan struct{}), release: make(chan struct{}), cancel: func() {}}
	release := sync.OnceFunc(func() { close(attachment.release) })
	t.Cleanup(release)
	h.captureManager = huntercapture.New(huntercapture.Config{BufferSize: 8, FilterInstaller: lifecycleFilterInstaller{attachment}, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&lifecycleCaptureInterface{path: file.Name()}}
	}}, context.Background())
	h.filterManager = filtering.New("capture-fault", h.captureManager, h)
	done := make(chan error, 1)
	go func() { done <- h.Start(context.Background()) }()
	select {
	case <-attachment.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("capture did not enter cleanup")
	}
	first := h.terminalError()
	var sourceError *capture.RuntimeError
	require.ErrorAs(t, first, &sourceError)
	require.Equal(t, "lifecycle-source", sourceError.Source)
	require.Equal(t, "read", sourceError.Operation)
	require.Error(t, sourceError.Unwrap())
	require.ErrorIs(t, h.ctx.Err(), context.Canceled)
	require.ErrorIs(t, h.Close(), ErrHunterRunning)
	select {
	case result := <-done:
		t.Fatalf("Start returned before capture owner joined: %v", result)
	default:
	}
	release()
	select {
	case result := <-done:
		require.ErrorIs(t, result, first)
	case <-time.After(5 * time.Second):
		t.Fatal("hunter did not join released capture owner")
	}
	require.NoError(t, h.Close())
}
