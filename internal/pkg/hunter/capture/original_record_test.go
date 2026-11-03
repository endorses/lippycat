//go:build hunter || all

package capture

import (
	"sync"
	"sync/atomic"
	"testing"

	corecapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/stretchr/testify/require"
)

func TestOriginalRecordHandlerSnapshotsAcrossCaptureGenerations(t *testing.T) {
	path := startupCapturePath(t, 2)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	releaseOnce := sync.OnceFunc(func() { close(release) })
	defer releaseOnce()
	restore := corecapture.SetPacketObserver(func(*corecapture.PacketInfo) { once.Do(func() { close(entered); <-release }) })
	defer restore()
	var first, second atomic.Uint64
	manager := New(Config{BufferSize: 8, OnOriginalRecord: func() { first.Add(1) }, CaptureInterfaces: func() []pcaptypes.PcapInterface { return []pcaptypes.PcapInterface{&startupTestInterface{path: path}} }}, t.Context())
	t.Cleanup(func() { releaseOnce(); manager.Stop() })
	require.NoError(t, manager.Start(nil))
	waitRuntimeResult(t, entered, "first source record not observed")
	manager.SetOriginalRecordHandler(func() { second.Add(1) })
	releaseOnce()
	waitRuntimeResult(t, manager.captureDone, "first generation did not join")
	require.Equal(t, uint64(2), first.Load())
	require.Zero(t, second.Load(), "active generation keeps its callback snapshot")
	buffer := manager.GetPacketBuffer()
	require.NoError(t, manager.Start(nil))
	waitRuntimeResult(t, manager.captureDone, "second generation did not join")
	require.Same(t, buffer, manager.GetPacketBuffer(), "restart preserves buffer ownership")
	require.Equal(t, uint64(2), first.Load())
	require.Equal(t, uint64(2), second.Load(), "reopening a PCAP is a new source read, not an index reread")
}
