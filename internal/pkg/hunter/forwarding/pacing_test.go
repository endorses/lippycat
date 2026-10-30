//go:build hunter || all

package forwarding

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/pacing"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
)

func awaitSend(t *testing.T, sent <-chan struct{}) {
	t.Helper()
	select {
	case <-sent:
	case <-time.After(time.Second):
		t.Fatal("data admission did not occur")
	}
}
func awaitPacingTimer(t *testing.T, clock *manualclock.Clock) {
	t.Helper()
	select {
	case <-clock.Scheduled:
	case <-time.After(time.Second):
		t.Fatal("pacing deadline was not scheduled")
	}
}

func advancePacingClock(t *testing.T, clock *manualclock.Clock, elapsed time.Duration) {
	t.Helper()
	require.Eventually(t, func() bool { return clock.AdvanceIfScheduled(elapsed) }, time.Second, time.Millisecond,
		"pacing deadline was not live before advancing the clock")
}

func TestPersistentSlowDeadlinesForPacketSenders(t *testing.T) {
	for _, durable := range []bool{false, true} {
		t.Run(map[bool]string{false: "best_effort", true: "reliable"}[durable], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			clock := manualclock.New()
			queue := make(chan *pipeline.PacketBatch, 8)
			config := Config{BatchSize: 1, SlowSendInterval: 100 * time.Millisecond, Clock: clock, DeferAdmission: true}
			if durable {
				config.DurableSendNext = func(ctx context.Context, stream data.DataService_StreamPacketsClient, wait func(context.Context) error) (uint64, error) {
					var next *pipeline.PacketBatch
					select {
					case <-ctx.Done():
						return 0, ctx.Err()
					case next = <-queue:
					}
					if err := wait(ctx); err != nil {
						return 0, err
					}
					if err := stream.Send(&data.PacketBatch{Sequence: next.Sequence}); err != nil {
						return 0, err
					}
					return 1, nil
				}
			}
			manager := New(config, &flowStats{}, nil, ctx, queue)
			stream := &recordingStream{ctx: ctx, sent: make(chan struct{}, 8)}
			manager.SetStream(stream)
			manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_SLOW})
			queue <- &pipeline.PacketBatch{Sequence: 1}
			queue <- &pipeline.PacketBatch{Sequence: 2}
			require.Never(t, func() bool { return len(stream.sent) > 0 }, 10*time.Millisecond, time.Millisecond)
			if !durable {
				require.Len(t, queue, 2, "startup must not consume the persistent queue")
			}
			manager.ReleaseAdmission()
			awaitSend(t, stream.sent)
			advancePacingClock(t, clock, 99*time.Millisecond)
			require.Never(t, func() bool { return len(stream.sent) > 0 }, 10*time.Millisecond, time.Millisecond)
			advancePacingClock(t, clock, time.Millisecond)
			awaitSend(t, stream.sent)

			// Idle time never leaves a buffered tick that can release a second burst.
			clock.Advance(24 * time.Hour)
			queue <- &pipeline.PacketBatch{Sequence: 3}
			awaitSend(t, stream.sent)
			queue <- &pipeline.PacketBatch{Sequence: 4}
			awaitPacingTimer(t, clock)
			require.Never(t, func() bool { return len(stream.sent) > 0 }, 10*time.Millisecond, time.Millisecond)
			manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
			clock.Advance(24 * time.Hour)
			require.Never(t, func() bool { return len(stream.sent) > 0 }, 10*time.Millisecond, time.Millisecond)
			manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_SLOW})
			awaitSend(t, stream.sent)
			queue <- &pipeline.PacketBatch{Sequence: 5}
			awaitPacingTimer(t, clock)
			manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_CONTINUE})
			awaitSend(t, stream.sent)
			cancel()
			manager.Wait()
		})
	}
}

func TestCancelledUnadmittedSenderLeavesQueueIntact(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	queue := make(chan *pipeline.PacketBatch, 1)
	queue <- &pipeline.PacketBatch{Sequence: 1}
	manager := New(Config{BatchSize: 1, DeferAdmission: true}, &flowStats{}, nil, ctx, queue)
	stream := &recordingStream{ctx: ctx, sent: make(chan struct{}, 1)}
	manager.SetStream(stream)
	cancel()
	manager.Wait()
	require.Len(t, queue, 1)
	require.Empty(t, stream.sent)
}

func TestDiskBacklogWaitsForAdmissionAndInitialPause(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stats := &flowStats{}
	manager := New(Config{BatchSize: 1, DiskBufferEnabled: true, DiskBufferDir: t.TempDir(), DiskBufferMaxSize: 1 << 20, DeferAdmission: true}, stats, nil, ctx, make(chan *pipeline.PacketBatch, 1))
	t.Cleanup(func() {
		cancel()
		manager.Wait()
		require.NoError(t, manager.Close())
	})
	require.NoError(t, manager.diskBuffer.Write(&data.PacketBatch{Sequence: 1, Packets: []*data.CapturedPacket{{Data: []byte{1}}}}))
	stream := &recordingStream{ctx: ctx, sent: make(chan struct{}, 1)}
	manager.SetStream(stream)
	require.Never(t, func() bool { return len(stream.sent) > 0 || manager.GetDiskBufferMetrics().PendingBatches != 1 }, 10*time.Millisecond, time.Millisecond)
	manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
	manager.ReleaseAdmission()
	require.Never(t, func() bool { return len(stream.sent) > 0 || manager.GetDiskBufferMetrics().PendingBatches != 1 }, 10*time.Millisecond, time.Millisecond)
	manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
	awaitSend(t, stream.sent)
	require.Zero(t, manager.GetDiskBufferMetrics().PendingBatches)
	require.Zero(t, stats.dropped.Load())
}

func TestInitialPauseAndCancelledPacingPreservePendingData(t *testing.T) {
	for _, initialPause := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel_deadline", true: "initial_pause"}[initialPause], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			queue := make(chan *pipeline.PacketBatch, 2)
			queue <- &pipeline.PacketBatch{Sequence: 1}
			queue <- &pipeline.PacketBatch{Sequence: 2}
			clock := manualclock.New()
			stats := &flowStats{}
			manager := New(Config{BatchSize: 1, Clock: clock, SlowSendInterval: time.Hour, DeferAdmission: true}, stats, nil, ctx, queue)
			state := data.FlowControl_FLOW_SLOW
			if initialPause {
				state = data.FlowControl_FLOW_PAUSE
			}
			manager.HandleFlowControl(&data.StreamControl{FlowControl: state})
			stream := &recordingStream{ctx: ctx, sent: make(chan struct{}, 2)}
			manager.SetStream(stream)
			manager.ReleaseAdmission()
			if initialPause {
				require.Never(t, func() bool { return len(stream.sent) > 0 }, 10*time.Millisecond, time.Millisecond)
				require.Len(t, queue, 2, "initial PAUSE must leave persistent backlog queued")
			} else {
				awaitSend(t, stream.sent)
				awaitPacingTimer(t, clock)
			}
			cancel()
			finished := make(chan struct{})
			go func() { manager.Wait(); close(finished) }()
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("cancellation did not release admission wait")
			}
			require.Empty(t, stream.sent, "cancelled sender must not admit another data message")
			require.Zero(t, stats.dropped.Load(), "waiting for admission is not a packet drop")
		})
	}
}

func TestSlowDeadlineSurvivesPacketConnectionGeneration(t *testing.T) {
	for _, durable := range []bool{false, true} {
		t.Run(map[bool]string{false: "best_effort", true: "reliable"}[durable], func(t *testing.T) {
			clock := manualclock.New()
			limiter := pacing.New(clock, 100*time.Millisecond)
			queue := make(chan *pipeline.PacketBatch, 2)
			config := Config{BatchSize: 1, Clock: clock, SlowSendInterval: 100 * time.Millisecond, AdmissionLimiter: limiter, DeferAdmission: true}
			if durable {
				config.DurableSendNext = func(ctx context.Context, stream data.DataService_StreamPacketsClient, wait func(context.Context) error) (uint64, error) {
					var next *pipeline.PacketBatch
					select {
					case <-ctx.Done():
						return 0, ctx.Err()
					case next = <-queue:
					}
					if err := wait(ctx); err != nil {
						return 0, err
					}
					if err := stream.Send(&data.PacketBatch{Sequence: next.Sequence}); err != nil {
						return 0, err
					}
					return 1, nil
				}
			}
			start := func() (*Manager, *recordingStream, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				manager := New(config, &flowStats{}, nil, ctx, queue)
				manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_SLOW})
				stream := &recordingStream{ctx: ctx, sent: make(chan struct{}, 2)}
				manager.SetStream(stream)
				manager.ReleaseAdmission()
				return manager, stream, cancel
			}
			first, firstStream, cancelFirst := start()
			queue <- &pipeline.PacketBatch{Sequence: 1}
			awaitSend(t, firstStream.sent)
			cancelFirst()
			first.Wait()
			clock.Advance(25 * time.Millisecond)
			second, secondStream, cancelSecond := start()
			defer cancelSecond()
			queue <- &pipeline.PacketBatch{Sequence: 2}
			require.Never(t, func() bool { return len(secondStream.sent) > 0 }, 10*time.Millisecond, time.Millisecond)
			advancePacingClock(t, clock, 74*time.Millisecond)
			require.Never(t, func() bool { return len(secondStream.sent) > 0 }, 10*time.Millisecond, time.Millisecond)
			advancePacingClock(t, clock, time.Millisecond)
			awaitSend(t, secondStream.sent)
			cancelSecond()
			second.Wait()
		})
	}
}
