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
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func samplingCaptureManager(t *testing.T) *huntercapture.Manager {
	t.Helper()
	manager := huntercapture.New(huntercapture.Config{BufferSize: 1}, t.Context())
	require.NoError(t, manager.PrepareBuffer())
	t.Cleanup(manager.Stop)
	return manager
}
func fillSamplingDrops(buffer *capture.PacketBuffer, count int) {
	for range count {
		buffer.Send(capture.PacketInfo{})
	}
}

func captureBufferLosses(buffer *capture.PacketBuffer) uint64 {
	snapshot := buffer.Snapshot()
	return uint64(snapshot.RegularDropped) + uint64(snapshot.SIPDropped)
}

// Each real reader reaches EOF between reports. Drive the input lanes before
// activation so their pressure and retirement tails do not depend on timing.
func TestOfflinePassReplacementAccountsForUnsampledCaptureQueues(t *testing.T) {
	h := finitePolicyHunter(t, false)
	h.statsCollector = stats.New()
	require.NoError(t, h.captureManager.PrepareBuffer())
	joined := make(chan struct{})
	close(joined)
	var refused, retired uint64
	for pass := 0; pass < 3; pass++ {
		buffer := h.captureManager.GetPacketBuffer()
		fillSamplingDrops(buffer, 100)
		require.NoError(t, h.captureManager.Start(nil))
		owner := h.captureManager.Completion()
		require.NoError(t, owner.Wait(t.Context()))
		buffer.Close()
		_, err := buffer.DiscardClosedOutput()
		require.NoError(t, err)
		tail := buffer.Snapshot()
		require.Positive(t, tail.RegularDropped)
		require.Positive(t, tail.RetiredPacketProducts)
		refused += uint64(tail.RegularDropped)
		retired += uint64(tail.RetiredPacketProducts)
		if pass < 2 {
			require.NoError(t, h.prepareNextOfflinePass(t.Context(), owner, joined))
		}
	}
	// A heartbeat/batch sample of the last buffer must include all three.
	h.statsCollector.ObserveCaptureBuffer(h.captureManager.GetPacketBuffer)
	report := h.statsCollector.ToProto(0)
	require.Equal(t, refused, report.CaptureBufferRegularDrops)
	require.Equal(t, refused, report.CaptureLosses)
	require.Equal(t, refused, report.PacketsDropped)
	require.Equal(t, retired, report.GetCaptureQueueRetiredPacketProducts())
	h.observeCaptureQueue()
	require.Equal(t, refused, h.statsCollector.ToProto(0).CaptureLosses)
}

func TestCaptureLossSamplingAccountsForEachBufferLifetime(t *testing.T) {
	for _, newCount := range []int{8, 300} {
		t.Run(map[bool]string{true: "lower replacement", false: "higher replacement"}[newCount < 100], func(t *testing.T) {
			first, second := samplingCaptureManager(t), samplingCaptureManager(t)
			h := &Hunter{captureManager: first, statsCollector: stats.New()}
			fillSamplingDrops(first.GetPacketBuffer(), 100)
			h.observeCaptureQueue()
			require.Positive(t, h.statsCollector.ToProto(0).CaptureLosses)
			// Include drops after the old owner's last periodic sample as well.
			fillSamplingDrops(first.GetPacketBuffer(), 17)
			fillSamplingDrops(second.GetPacketBuffer(), newCount)
			oldTotal := captureBufferLosses(first.GetPacketBuffer())
			newTotal := captureBufferLosses(second.GetPacketBuffer())
			h.captureManager = second
			h.observeCaptureQueue()
			require.Equal(t, oldTotal+newTotal, h.statsCollector.ToProto(0).CaptureLosses)
			h.observeCaptureQueue()
			require.Equal(t, oldTotal+newTotal, h.statsCollector.ToProto(0).CaptureLosses, "same snapshot cannot add losses twice")
		})
	}
}

func TestCaptureLossFinalSampleWaitsForReadersWithoutPeriodicTick(t *testing.T) {
	file, err := os.Create(filepath.Join(t.TempDir(), "empty.pcap"))
	require.NoError(t, err)
	require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
	require.NoError(t, file.Close())
	attachment := &lifecycleAttachment{entered: make(chan struct{}), release: make(chan struct{}), cancel: func() {}}
	release := sync.OnceFunc(func() { close(attachment.release) })
	manager := huntercapture.New(huntercapture.Config{BufferSize: 1, FilterInstaller: lifecycleFilterInstaller{attachment}, CaptureInterfaces: func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{lifecycleOfflineCapture(file.Name(), attachment)}
	}}, context.Background())
	t.Cleanup(func() { release(); manager.Stop() })
	require.NoError(t, manager.Start(nil))
	select {
	case <-attachment.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("capture did not enter cleanup")
	}
	fillSamplingDrops(manager.GetPacketBuffer(), 32)
	want := captureBufferLosses(manager.GetPacketBuffer())
	require.Positive(t, want)
	h := &Hunter{captureManager: manager, statsCollector: stats.New()}
	finished := make(chan struct{})
	go func() { h.joinCaptureAndSampleLosses(); close(finished) }()
	require.Zero(t, h.statsCollector.ToProto(0).CaptureLosses, "no periodic sample has run")
	select {
	case <-finished:
		t.Fatal("final sampling returned before capture joined")
	default:
	}
	release()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("final sampling did not join")
	}
	require.Equal(t, want, h.statsCollector.ToProto(0).CaptureLosses)
	h.observeCaptureQueue()
	require.Equal(t, want, h.statsCollector.ToProto(0).CaptureLosses, "final sample is not counted twice")
}
