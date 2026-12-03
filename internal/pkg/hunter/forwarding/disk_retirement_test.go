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
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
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
	require.NotNil(t, collector.ToProto(0).BestEffortDiskReplayDiscardedPacketProducts)
	require.Zero(t, collector.ToProto(0).GetBestEffortDiskReplayDiscardedPacketProducts())
	require.NotNil(t, collector.ToProto(0).BestEffortDiskReplayDiscardedUnknownRecords)
	require.Zero(t, collector.ToProto(0).GetBestEffortDiskReplayDiscardedUnknownRecords())
	require.Len(t, queue, 1)
	require.Zero(t, manager.GetDiskBufferMetrics().PendingBatches)
}

func TestDiskCloseSettlesUnknownRecordsByLatchedCause(t *testing.T) {
	collector := stats.New()
	initial := collector.CounterSnapshot()
	require.False(t, initial.BestEffortDiskRetirementDiscardsKnown)
	initialHeartbeat := collector.ToProto(0)
	require.Nil(t, initialHeartbeat.BestEffortDiskShutdownDiscardedUnknownRecords)
	require.Nil(t, initialHeartbeat.BestEffortDiskRetirementDiscardedUnknownRecords)

	blockedDir := filepath.Join(t.TempDir(), "not-a-directory")
	require.NoError(t, os.WriteFile(blockedDir, nil, 0600))
	failed := New(Config{DiskBufferEnabled: true, DiskBufferDir: blockedDir, BatchSink: func(*pipeline.PacketBatch) error { return nil }}, collector, nil, t.Context(), nil)
	require.Nil(t, failed.GetDiskBufferMetrics())
	require.NoError(t, failed.Close())
	require.False(t, collector.CounterSnapshot().BestEffortDiskRetirementDiscardsKnown)

	for _, shutdown := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		dir := t.TempDir()
		queue := make(chan *pipeline.PacketBatch)
		manager := New(Config{BatchSize: 10, DeferAdmission: true, DiskBufferEnabled: true, DiskBufferDir: dir, DiskBufferMaxSize: 1 << 20}, collector, nil, ctx, queue)
		before := collector.CounterSnapshot()
		require.True(t, before.BestEffortDiskRetirementDiscardsKnown)
		require.Equal(t, initial.Epoch, before.Epoch)
		for range 2 {
			_, err := manager.AddObservedPacket(packet())
			require.NoError(t, err)
		}
		manager.SendBatch()
		require.EqualValues(t, 1, manager.GetDiskBufferMetrics().PendingBatches)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "batch-0000000001.pb"), []byte{0}, 0600))
		cancel()
		manager.Wait()
		if shutdown {
			require.NoError(t, manager.CloseForShutdown())
			require.NoError(t, manager.Close())
		} else {
			require.NoError(t, manager.Close())
			require.NoError(t, manager.CloseForShutdown())
		}
		after := collector.CounterSnapshot()
		heartbeat := collector.ToProto(0)
		require.NotNil(t, heartbeat.BestEffortDiskShutdownDiscardedUnknownRecords)
		require.NotNil(t, heartbeat.BestEffortDiskRetirementDiscardedUnknownRecords)
		require.Equal(t, after.Epoch, heartbeat.GetCounterEpoch())
		require.Equal(t, after.BestEffortDiskShutdownDiscardedUnknownRecords, heartbeat.GetBestEffortDiskShutdownDiscardedUnknownRecords())
		require.Equal(t, after.BestEffortDiskRetirementDiscardedUnknownRecords, heartbeat.GetBestEffortDiskRetirementDiscardedUnknownRecords())
		require.Equal(t, before.Retirement+2, after.Retirement)
		require.Equal(t, before.Dropped+2, after.Dropped)
		require.Equal(t, before.PostCaptureDropped, after.PostCaptureDropped)
		require.Zero(t, after.BestEffortDiskReplayDiscardedUnknownRecords)
		require.Zero(t, after.BestEffortDiskReplayDiscardedPacketProducts)
		require.EqualValues(t, 1, after.BestEffortDiskRetirementDiscardedUnknownRecords)
		require.EqualValues(t, 2, after.ManagerRetirementDiscardedPacketProducts)
		if shutdown {
			require.EqualValues(t, 1, after.BestEffortDiskShutdownDiscardedUnknownRecords)
			require.EqualValues(t, 2, after.ShutdownDiscardedPacketProducts)
		} else {
			require.Zero(t, after.BestEffortDiskShutdownDiscardedUnknownRecords)
			require.Zero(t, after.ShutdownDiscardedPacketProducts)
		}
	}

	// An ordinary memory-only successor inherits the active source lifetime.
	var sealed *pipeline.PacketBatch
	replacement := New(Config{BatchSize: 1, BatchSink: func(b *pipeline.PacketBatch) error { sealed = b; return nil }}, collector, nil, t.Context(), nil)
	_, err := replacement.AddObservedPacket(packet())
	require.NoError(t, err)
	replacement.SendBatch()
	require.NotNil(t, sealed)
	require.Equal(t, initial.Epoch, sealed.Stats.CounterEpoch)
	require.True(t, sealed.Stats.BestEffortDiskShutdownDiscardedUnknownRecordsKnown)
	require.True(t, sealed.Stats.BestEffortDiskRetirementDiscardedUnknownRecordsKnown)
	require.EqualValues(t, 1, sealed.Stats.BestEffortDiskShutdownDiscardedUnknownRecords)
	require.EqualValues(t, 1, sealed.Stats.BestEffortDiskRetirementDiscardedUnknownRecords)
	require.NoError(t, replacement.Close())
}

func TestDiskCloseKeepsLegacyPacketAccounting(t *testing.T) {
	collector := &flowStats{}
	dir := t.TempDir()
	manager := New(Config{DiskBufferEnabled: true, DiskBufferDir: dir, BatchSink: func(*pipeline.PacketBatch) error { return nil }}, collector, nil, t.Context(), nil)
	require.NoError(t, manager.diskBuffer.Write(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("selected")}}}))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "batch-0000000001.pb"), []byte{0}, 0600))
	require.NoError(t, manager.Close())
	require.NoError(t, manager.CloseForShutdown())
	dropped, retired := collector.GetDropCounts()
	require.Zero(t, dropped)
	require.EqualValues(t, 1, retired)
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

func TestDiskReadFailureSettlesKnownProductsAndUnknownRecordsOnce(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "normalization", true: "corrupt_record"}[corrupt], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			collector := stats.New()
			dir := t.TempDir()
			pool := payloadbudget.New(4096)
			manager := New(Config{ForwardingPayloadPool: pool, BatchSize: 1, DeferAdmission: true, DiskBufferEnabled: true, DiskBufferDir: dir, DiskBufferMaxSize: 1 << 20}, collector, nil, ctx, nil)
			initial := collector.ToProto(0)
			require.NotNil(t, initial.BestEffortDiskReplayDiscardedPacketProducts)
			require.Zero(t, initial.GetBestEffortDiskReplayDiscardedPacketProducts())
			require.NotNil(t, initial.BestEffortDiskReplayDiscardedUnknownRecords)
			require.Zero(t, initial.GetBestEffortDiskReplayDiscardedUnknownRecords())
			wire := &data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("one"), Metadata: &data.PacketMetadata{Info: "checked"}}, {Data: []byte("two"), CaptureSelectionProof: []byte("legacy"), LearnedCaptureEvidence: &learnedevidence.LearnedCaptureEvidence{}}}}
			require.NoError(t, manager.diskBuffer.Write(wire))
			if corrupt {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "batch-0000000000.pb"), []byte{0}, 0600))
			}
			// Unadmitted records have no trusted product count. A nonempty
			// directory stays on disk after the reader settles its disposition.
			unknown := filepath.Join(dir, "batch-0000000001.pb")
			if corrupt {
				require.NoError(t, os.Mkdir(unknown, 0700))
				require.NoError(t, os.WriteFile(filepath.Join(unknown, "child"), nil, 0600))
			} else {
				require.NoError(t, os.WriteFile(unknown, []byte{0}, 0600))
			}
			ticks := make(chan time.Time)
			done := make(chan struct{})
			go func() { defer close(done); manager.sendQueuedBatches(ticks) }()
			ticks <- time.Now()
			require.Eventually(t, func() bool { return collector.GetDropped() == 2 }, time.Second, time.Millisecond)
			ticks <- time.Now()
			require.Eventually(t, func() bool { return collector.ToProto(0).GetBestEffortDiskReplayDiscardedUnknownRecords() == 1 }, time.Second, time.Millisecond)
			ticks <- time.Now() // No further settlement on empty read or close.
			cancel()
			<-done
			manager.Wait()
			require.Zero(t, pool.Snapshot().Bytes)
			if corrupt {
				require.DirExists(t, unknown)
				closeErr := manager.Close()
				require.ErrorContains(t, closeErr, "remove buffer file")
				require.ErrorIs(t, manager.CloseForShutdown(), closeErr)
			} else {
				require.NoError(t, manager.Close())
				require.NoError(t, manager.CloseForShutdown())
			}
			require.EqualValues(t, 2, collector.GetDropped())
			require.Zero(t, collector.GetRetirementDiscards())
			require.Zero(t, collector.ToProto(0).GetBatchQueueRefusedPacketProducts())
			heartbeat := collector.ToProto(0)
			require.EqualValues(t, 2, heartbeat.BatchChannelDrops)
			require.EqualValues(t, 2, heartbeat.GetBestEffortDiskReplayDiscardedPacketProducts())
			require.EqualValues(t, 1, heartbeat.GetBestEffortDiskReplayDiscardedUnknownRecords())
			require.Zero(t, heartbeat.GetBestEffortEncodingErrorPacketProducts())
			require.Zero(t, heartbeat.GetSendErrorPacketProducts())
			retirement := collector.CounterSnapshot()
			require.True(t, retirement.BestEffortDiskRetirementDiscardsKnown)
			require.Zero(t, retirement.BestEffortDiskShutdownDiscardedUnknownRecords)
			require.Zero(t, retirement.BestEffortDiskRetirementDiscardedUnknownRecords)

			// A replacement route's sealed batch snapshots the same collector.
			var sealed *pipeline.PacketBatch
			next := New(Config{BatchSize: 1, BatchSink: func(b *pipeline.PacketBatch) error { sealed = b; return nil }}, collector, nil, t.Context(), nil)
			_, err := next.AddObservedPacket(packet())
			require.NoError(t, err)
			next.SendBatch()
			require.NotNil(t, sealed)
			require.True(t, sealed.Stats.BestEffortDiskReplayDiscardedPacketProductsKnown)
			require.True(t, sealed.Stats.BestEffortDiskReplayDiscardedUnknownRecordsKnown)
			require.Equal(t, heartbeat.GetBestEffortDiskReplayDiscardedPacketProducts(), sealed.Stats.BestEffortDiskReplayDiscardedPacketProducts)
			require.Equal(t, heartbeat.GetBestEffortDiskReplayDiscardedUnknownRecords(), sealed.Stats.BestEffortDiskReplayDiscardedUnknownRecords)
			require.Equal(t, initial.CounterEpoch, sealed.Stats.CounterEpoch)
			require.NoError(t, next.Close())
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

func TestDiskReplayDiscardsRequireTerminalRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	pool := payloadbudget.New(128)
	collector := stats.New()
	m := New(Config{DeferAdmission: true, ForwardingPayloadPool: pool, DiskBufferEnabled: true, DiskBufferDir: t.TempDir(), BatchSize: 1}, collector, nil, ctx, nil)
	// The second record's conservative reservation can never fit even an empty pool.
	for _, size := range []int{1, 128} {
		require.NoError(t, m.diskBuffer.Write(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: make([]byte, size)}}}))
	}
	holder, err := pool.TryAcquire(nil, make([]byte, 128))
	require.NoError(t, err)
	defer holder.Release()
	m.stream = &recordingStream{ctx: ctx, sent: make(chan struct{}, 1)}
	ticks := make(chan time.Time)
	done := make(chan struct{})
	go func() { defer close(done); m.sendQueuedBatches(ticks) }()
	t.Cleanup(func() {
		cancel()
		<-done
		m.Wait()
		require.NoError(t, m.Close())
	})
	tick := func() {
		t.Helper()
		select {
		case ticks <- time.Now():
		case <-time.After(time.Second):
			t.Fatal("sender failed to process a disk tick")
		}
	}
	tick()
	tick() // Receiving this tick joins the previous read.
	require.EqualValues(t, 2, m.GetDiskBufferMetrics().PendingBatches)
	before := collector.ToProto(0)
	require.EqualValues(t, 0, before.GetBestEffortDiskReplayDiscardedPacketProducts())
	require.EqualValues(t, 0, before.GetBestEffortDiskReplayDiscardedUnknownRecords())

	holder.Release()
	// A tick already in flight may consume the first record after the credit
	// returns. Extra empty reads exercise the same settlement boundary.
	for range 4 {
		tick()
	}
	after := collector.ToProto(0)
	require.EqualValues(t, 1, after.GetBestEffortHandedOffPacketProducts())
	require.EqualValues(t, 1, after.GetBestEffortDiskReplayDiscardedPacketProducts())
	require.EqualValues(t, 1, after.BatchChannelDrops)
	require.Zero(t, after.GetBestEffortDiskReplayDiscardedUnknownRecords())
	require.Zero(t, after.GetBestEffortNoStreamPacketProducts())
	require.Zero(t, after.GetRetirementDiscards())
	require.Zero(t, m.GetDiskBufferMetrics().PendingBatches)
}
