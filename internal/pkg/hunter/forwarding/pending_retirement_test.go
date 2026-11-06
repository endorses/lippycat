//go:build hunter || all

package forwarding

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
)

func TestBestEffortPendingBatchRetiresBeforeAdmission(t *testing.T) {
	for _, disk := range []bool{false, true} {
		for _, pause := range []bool{false, true} {
			name := map[bool]string{false: "memory", true: "disk"}[disk] + "/" + map[bool]string{false: "slow", true: "paused_after_dequeue"}[pause]
			t.Run(name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				clock := manualclock.New()
				collector := stats.New()
				queue := make(chan *pipeline.PacketBatch, 2)
				config := Config{BatchSize: 1, DeferAdmission: true, Clock: clock, SlowSendInterval: time.Hour}
				if disk {
					config.DiskBufferEnabled = true
					config.DiskBufferDir = t.TempDir()
					config.DiskBufferMaxSize = 1 << 20
				}
				manager := New(config, collector, nil, ctx, queue)
				t.Cleanup(func() {
					cancel()
					manager.Wait()
					require.NoError(t, manager.Close())
				})
				stream := &recordingStream{ctx: ctx, sent: make(chan struct{}, 1)}
				manager.SetStream(stream)
				manager.pacer.Admit()
				manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_SLOW})
				pending := &pipeline.PacketBatch{Sequence: 1, Packets: []*pipeline.PacketEnvelope{packet(), packet()}}
				if disk {
					wire, err := grpcadapter.ToPacketBatch(pending)
					require.NoError(t, err)
					require.NoError(t, manager.diskBuffer.Write(wire))
				} else {
					queue <- pending
				}
				manager.ReleaseAdmission()
				// A pacing timer can only be scheduled after this batch was
				// removed from its queue and became the sender's pending work.
				awaitPacingTimer(t, clock)
				require.Empty(t, queue)
				if disk {
					require.Zero(t, manager.GetDiskBufferMetrics().PendingBatches)
				}
				if pause {
					manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
				}
				queue <- &pipeline.PacketBatch{Sequence: 2, Packets: []*pipeline.PacketEnvelope{packet(), packet(), packet()}}
				require.Zero(t, collector.GetRetirementDiscards(), "waiting work is still owned")
				cancel()
				manager.Wait()
				require.Empty(t, stream.sent)
				require.EqualValues(t, 2, collector.GetRetirementDiscards())
				require.Zero(t, collector.ToProto(0).BatchChannelDrops)
				require.Len(t, queue, 1, "the successor still owns queued work")
				require.NoError(t, manager.Close())
				require.NoError(t, manager.Close())
				require.EqualValues(t, 2, collector.GetRetirementDiscards(), "Close must not recount sender retirement")

				nextCtx, cancelNext := context.WithCancel(t.Context())
				next := New(Config{BatchSize: 1}, collector, nil, nextCtx, queue)
				nextStream := &recordingStream{ctx: nextCtx, sent: make(chan struct{}, 1)}
				next.SetStream(nextStream)
				t.Cleanup(func() {
					cancelNext()
					next.Wait()
					require.NoError(t, next.Close())
				})
				awaitSend(t, nextStream.sent)
				require.Eventually(t, func() bool { return collector.GetForwarded() == 3 }, time.Second, time.Millisecond)
				cancelNext()
				next.Wait()
				require.Equal(t, []uint64{2}, nextStream.sequences)
				require.EqualValues(t, 2, collector.GetDropped(), "replacement sends and snapshots must not recount retirement")
			})
		}
	}
}

func TestBestEffortFailedSendDoesNotRetirePendingBatchTwice(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := stats.New()
	queue := make(chan *pipeline.PacketBatch, 2)
	manager := New(Config{BatchSize: 1, DeferAdmission: true}, collector, nil, ctx, queue)
	stream := &blockingStream{ctx: ctx, started: make(chan struct{})}
	manager.SetStream(stream)
	t.Cleanup(func() {
		cancel()
		manager.Wait()
		require.NoError(t, manager.Close())
	})
	queue <- &pipeline.PacketBatch{Sequence: 1, Packets: []*pipeline.PacketEnvelope{packet(), packet()}}
	queue <- &pipeline.PacketBatch{Sequence: 2, Packets: []*pipeline.PacketEnvelope{packet()}}
	manager.ReleaseAdmission()
	awaitSend(t, stream.started)
	cancel()
	manager.Wait()
	require.EqualValues(t, 1, stream.sends.Load(), "a failed whole-message send has an uncertain remote outcome")
	require.EqualValues(t, 2, collector.GetDropped())
	require.EqualValues(t, 2, collector.ToProto(0).BatchChannelDrops)
	require.Zero(t, collector.GetRetirementDiscards(), "sendBatch already settled its local failure accounting")
	require.Len(t, queue, 1)
	require.NoError(t, manager.Close())
	require.NoError(t, manager.Close())
	require.EqualValues(t, 2, collector.GetDropped())
}

func TestBestEffortCancellationBeforeAdmissionLeavesQueuedProducts(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := stats.New()
	queue := make(chan *pipeline.PacketBatch, 1)
	queue <- &pipeline.PacketBatch{Sequence: 1, Packets: []*pipeline.PacketEnvelope{packet()}}
	manager := New(Config{BatchSize: 1, DeferAdmission: true}, collector, nil, ctx, queue)
	manager.SetStream(&recordingStream{ctx: ctx, sent: make(chan struct{}, 1)})
	cancel()
	manager.ReleaseAdmission()
	manager.Wait()
	require.NoError(t, manager.Close())
	require.Len(t, queue, 1)
	require.Zero(t, collector.GetDropped())
	require.Zero(t, collector.GetRetirementDiscards())
}

func TestBestEffortPausedPendingDoesNotConsumeLaterDiskTicks(t *testing.T) {
	for _, resume := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "resume"}[resume], func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			collector := stats.New()
			clock := manualclock.New()
			// The supplied sink suppresses the automatic sender; exercise its
			// exact queue loop below with controlled disk ticks instead.
			manager := New(Config{
				BatchSize: 1, BatchSink: func(*pipeline.PacketBatch) error { return nil },
				Clock: clock, SlowSendInterval: time.Hour,
				DiskBufferEnabled: true, DiskBufferDir: t.TempDir(), DiskBufferMaxSize: 1 << 20,
			}, collector, nil, ctx, make(chan *pipeline.PacketBatch, 1))
			stream := &recordingStream{ctx: ctx, sent: make(chan struct{}, 2)}
			manager.SetStream(stream)
			manager.pacer.Admit()
			manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_SLOW})
			for sequence, count := range []int{2, 3} {
				batch := &pipeline.PacketBatch{Sequence: uint64(sequence + 1)}
				for range count {
					batch.Packets = append(batch.Packets, packet())
				}
				wire, err := grpcadapter.ToPacketBatch(batch)
				require.NoError(t, err)
				require.NoError(t, manager.diskBuffer.Write(wire))
			}
			ticks := make(chan time.Time, 4)
			done := make(chan struct{})
			go func() {
				defer close(done)
				manager.sendQueuedBatches(ticks)
			}()
			t.Cleanup(func() {
				cancel()
				awaitSend(t, done)
				require.NoError(t, manager.Close())
			})
			ticks <- clock.Now()
			awaitPacingTimer(t, clock)
			require.EqualValues(t, 1, manager.GetDiskBufferMetrics().TotalReads)
			manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
			for range 3 {
				ticks <- clock.Now()
			}
			// The pacing barrier proves the first batch is already owned. A
			// pending batch now stays inside admission until resume/cancel;
			// even buffered disk ticks cannot replace it or read the next one.
			require.Len(t, ticks, 3)
			require.EqualValues(t, 1, manager.GetDiskBufferMetrics().PendingBatches)
			require.Zero(t, collector.GetDropped())
			if resume {
				manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
				awaitSend(t, stream.sent)
				awaitSend(t, stream.sent)
				require.Eventually(t, func() bool { return collector.GetForwarded() == 5 }, time.Second, time.Millisecond)
			}
			cancel()
			awaitSend(t, done)
			if resume {
				require.Equal(t, []uint64{1, 2}, stream.sequences)
				require.Zero(t, collector.GetRetirementDiscards())
				require.Zero(t, manager.GetDiskBufferMetrics().PendingBatches)
			} else {
				require.Empty(t, stream.sent)
				require.EqualValues(t, 2, collector.GetRetirementDiscards(), "only the dequeued first batch retired")
				require.EqualValues(t, 1, manager.GetDiskBufferMetrics().PendingBatches)
				require.EqualValues(t, 1, manager.GetDiskBufferMetrics().TotalReads)
			}
			require.NoError(t, manager.Close())
			require.NoError(t, manager.Close())
			if resume {
				require.Zero(t, collector.GetRetirementDiscards())
			} else {
				require.EqualValues(t, 5, collector.GetRetirementDiscards(), "pending and queued disk products settle once at their respective owners")
			}
			require.Zero(t, manager.GetDiskBufferMetrics().PendingBatches)
		})
	}
}
