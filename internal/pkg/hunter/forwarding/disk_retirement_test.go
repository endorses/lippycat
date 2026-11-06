//go:build hunter || all

package forwarding

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/learnedevidence"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestRouteCloseSettlesDiskProductsAndPreservesSharedMemory(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := stats.New()
	queue := make(chan *pipeline.PacketBatch, 1)
	queue <- &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet()}}
	manager := New(Config{BatchSize: 10, DeferAdmission: true, DiskBufferEnabled: true, DiskBufferDir: t.TempDir(), DiskBufferMaxSize: 1 << 20}, collector, nil, ctx, queue)
	for _, count := range []int{2, 5} {
		for range count {
			_, err := manager.AddObservedPacket(packet())
			require.NoError(t, err)
		}
		manager.SendBatch()
	}
	require.EqualValues(t, 2, manager.GetDiskBufferMetrics().PendingBatches)
	cancel()
	manager.Wait()
	require.NoError(t, manager.Close())
	require.NoError(t, manager.Close())
	require.EqualValues(t, 7, collector.GetRetirementDiscards())
	require.Zero(t, collector.ToProto(0).BatchChannelDrops)
	require.Zero(t, collector.ToProto(0).GetBatchQueueRefusedPacketProducts())
	require.Len(t, queue, 1)
	require.Zero(t, manager.GetDiskBufferMetrics().PendingBatches)
}

func TestRouteCloseReleasesSelectionOutsideAdmissionAndSealLocks(t *testing.T) {
	manager := New(Config{BatchSize: 10, BatchSink: func(*pipeline.PacketBatch) error { return nil }}, stats.New(), nil, t.Context(), nil)
	released := make(chan struct{})
	_, err := manager.AddObservedPacket(&pipeline.PacketEnvelope{ReleaseCaptureSelection: func() {
		// Both producer entry points must be usable from owner cleanup after
		// the closed fence has been installed.
		_, err := manager.AddObservedPacket(packet())
		require.ErrorIs(t, err, ErrCaptureProvenance)
		manager.SendBatch()
		close(released)
	}})
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { done <- manager.Close() }()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("selection callback ran under a producer lock")
	}
	<-released
	require.NoError(t, manager.Close())
}

func TestDiskReadFailureSettlesGenericProductsOnce(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "normalization", true: "corrupt_record"}[corrupt], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			collector := stats.New()
			dir := t.TempDir()
			manager := New(Config{BatchSize: 1, BatchSink: func(*pipeline.PacketBatch) error { return nil }, DiskBufferEnabled: true, DiskBufferDir: dir, DiskBufferMaxSize: 1 << 20}, collector, nil, ctx, nil)
			wire := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("one")}, {Data: []byte("two"), CaptureSelectionProof: []byte("legacy"), LearnedCaptureEvidence: &learnedevidence.LearnedCaptureEvidence{}}}}
			require.NoError(t, manager.diskBuffer.Write(wire))
			if corrupt {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "batch-0000000000.pb"), []byte{0}, 0600))
			}
			ticks := make(chan time.Time)
			done := make(chan struct{})
			go func() { defer close(done); manager.sendQueuedBatches(ticks) }()
			ticks <- time.Now()
			require.Eventually(t, func() bool { return collector.GetDropped() == 2 }, time.Second, time.Millisecond)
			ticks <- time.Now() // The failed record cannot settle a second time.
			cancel()
			<-done
			require.NoError(t, manager.Close())
			require.NoError(t, manager.Close())
			require.EqualValues(t, 2, collector.GetDropped())
			require.Zero(t, collector.GetRetirementDiscards())
			require.Zero(t, collector.ToProto(0).GetBatchQueueRefusedPacketProducts())
		})
	}
}

func TestRouteCloseJoinsDetachedBatchAdmission(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := stats.New()
	manager := New(Config{BatchSize: 1, DeferAdmission: true, DiskBufferEnabled: true, DiskBufferDir: t.TempDir(), DiskBufferMaxSize: 1 << 20}, collector, nil, ctx, make(chan *pipeline.PacketBatch))
	entered, release := make(chan struct{}), make(chan struct{})
	_, err := manager.AddObservedPacket(&pipeline.PacketEnvelope{Data: []byte("selected"), ReleaseCaptureSelection: func() { close(entered); <-release }})
	require.NoError(t, err)
	sealed := make(chan struct{})
	go func() { manager.SendBatch(); close(sealed) }()
	<-entered
	closed := make(chan error, 1)
	go func() { closed <- manager.Close() }()
	select {
	case <-closed:
		t.Fatal("Close overtook detached custody admission")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	<-sealed
	require.NoError(t, <-closed)
	cancel()
	manager.Wait()
	require.EqualValues(t, 1, collector.GetRetirementDiscards())
	require.EqualValues(t, 1, manager.GetDiskBufferMetrics().TotalWrites)
	require.Zero(t, collector.ToProto(0).GetBatchQueueRefusedPacketProducts())
	require.NoError(t, manager.Close())
}
