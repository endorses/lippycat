//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type deliveryStream struct {
	recordingStream
	entered chan struct{}
	release chan struct{}
	err     error
}

func (s *deliveryStream) Send(batch *data.PacketBatch) error {
	if s.entered != nil {
		s.entered <- struct{}{}
		select {
		case <-s.release:
		case <-s.ctx.Done():
			return s.ctx.Err()
		}
	}
	if s.err != nil {
		return s.err
	}
	return s.recordingStream.Send(batch)
}

func newDeliveryManager(t *testing.T, config Config, queueSize int) (*Manager, *deliveryStream, *flowStats, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	stats := &flowStats{}
	manager, err := NewChecked(config, stats, nil, ctx, make(chan *pipeline.PacketBatch, queueSize))
	require.NoError(t, err)
	stream := &deliveryStream{recordingStream: recordingStream{ctx: ctx}}
	manager.SetStream(stream)
	return manager, stream, stats, func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) }
}

func awaitDelivery(manager *Manager, ctx context.Context) <-chan error {
	done := make(chan error, 1)
	go func() { done <- manager.WaitDelivery(ctx) }()
	return done
}

func requireDeliveryPending(t *testing.T, done <-chan error) {
	t.Helper()
	synctest.Wait()
	select {
	case err := <-done:
		t.Fatalf("delivery completed before its owned work settled: %v", err)
	default:
	}
}

func TestWaitDeliveryJoinsBlockedWholeMessageSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, stream, stats, cleanup := newDeliveryManager(t, Config{BatchSize: 1, DeferAdmission: true}, 1)
		defer cleanup()
		stream.entered, stream.release = make(chan struct{}, 1), make(chan struct{})
		manager.AddPacketToBatch(packet())
		manager.SendBatch()
		manager.ReleaseAdmission()
		<-stream.entered
		require.Empty(t, manager.batchQueue, "empty memory queue does not mean Send has returned")
		done := awaitDelivery(manager, context.Background())
		requireDeliveryPending(t, done)
		close(stream.release)
		require.NoError(t, <-done)
		require.EqualValues(t, 1, stats.forwarded.Load())
		require.Zero(t, stats.retirement.Load())
	})
}

func TestWaitDeliveryHonorsPauseAndFinalSeal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, _, stats, cleanup := newDeliveryManager(t, Config{BatchSize: 10, DeferAdmission: true}, 2)
		defer cleanup()
		manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
		manager.AddPacketToBatch(packet())
		manager.SendBatch() // caller's final partial seal, before the barrier
		manager.ReleaseAdmission()
		done := awaitDelivery(manager, context.Background())
		requireDeliveryPending(t, done)
		require.Len(t, manager.batchQueue, 1)
		require.Zero(t, stats.forwarded.Load())
		manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
		require.NoError(t, <-done)
		require.EqualValues(t, 1, stats.forwarded.Load())
		require.NoError(t, manager.WaitDelivery(context.Background()), "an empty subsequent barrier is passive")
	})
}

func TestWaitDeliveryDrainsMemoryThenPhysicalDisk(t *testing.T) {
	manager, stream, stats, cleanup := newDeliveryManager(t, Config{BatchSize: 1, DeferAdmission: true, DiskBufferEnabled: true, DiskBufferDir: t.TempDir(), DiskBufferMaxSize: 1 << 20}, 1)
	defer cleanup()
	for range 4 {
		manager.AddPacketToBatch(packet())
		manager.SendBatch()
	}
	require.Len(t, manager.batchQueue, 1)
	require.EqualValues(t, 3, manager.GetDiskBufferMetrics().PendingBatches)
	manager.ReleaseAdmission()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	require.NoError(t, manager.WaitDelivery(ctx))
	require.Empty(t, manager.batchQueue)
	require.Zero(t, manager.GetDiskBufferMetrics().PendingBatches)
	require.EqualValues(t, 4, stats.forwarded.Load())
	stream.mu.Lock()
	require.Equal(t, []uint64{1, 2, 3, 4}, stream.sequences)
	stream.mu.Unlock()
	require.NoError(t, manager.WaitDelivery(ctx), "disk emptiness must be physically observed on each barrier")
}

func TestWaitDeliveryCanceledWaitDoesNotBlockSenderOrNextBarrier(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		manager, stream, _, cleanup := newDeliveryManager(t, Config{BatchSize: 1, DeferAdmission: true}, 1)
		defer cleanup()
		stream.entered, stream.release = make(chan struct{}, 1), make(chan struct{})
		manager.AddPacketToBatch(packet())
		manager.SendBatch()
		manager.ReleaseAdmission()
		<-stream.entered
		ctx, cancel := context.WithCancel(context.Background())
		first := awaitDelivery(manager, ctx)
		requireDeliveryPending(t, first)
		cancel()
		require.ErrorIs(t, <-first, context.Canceled)
		second := awaitDelivery(manager, context.Background())
		requireDeliveryPending(t, second)
		close(stream.release)
		require.NoError(t, <-second)
	})
}

func TestWaitDeliveryClassifiesOnlyObservedHandoffFailures(t *testing.T) {
	for _, outcome := range []string{"success", "queue_refusal", "selection", "unsupported", "conversion", "rpc"} {
		t.Run(outcome, func(t *testing.T) {
			manager, stream, stats, cleanup := newDeliveryManager(t, Config{BatchSize: 1, DeferAdmission: true}, 1)
			defer cleanup()
			envelope := packet()
			switch outcome {
			case "selection":
				manager.SetApplicationFilter(&revalidationFilter{})
				envelope = selectedRevalidationPacket()
			case "unsupported":
				envelope.LinkType = layers.LinkType(276)
			case "rpc":
				stream.err = errors.New("uncertain handoff")
			}
			manager.AddPacketToBatch(envelope)
			manager.SendBatch()
			if outcome == "queue_refusal" {
				manager.AddPacketToBatch(packet())
				manager.SendBatch()
				require.EqualValues(t, 1, stats.dropped.Load())
			}
			if outcome == "conversion" {
				batch := <-manager.batchQueue
				batch.CreatedAt = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
				manager.batchQueue <- batch
			}
			manager.ReleaseAdmission()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			err := manager.WaitDelivery(ctx)
			if outcome == "unsupported" || outcome == "conversion" || outcome == "rpc" {
				require.ErrorIs(t, err, ErrDeliveryIncomplete)
			} else {
				require.NoError(t, err)
			}
			require.Zero(t, stats.retirement.Load())
		})
	}
}

func TestWaitDeliveryUnavailableAndUnsupportedArePassive(t *testing.T) {
	require.ErrorIs(t, (*Manager)(nil).WaitDelivery(context.Background()), ErrDeliveryIncomplete)
	require.ErrorIs(t, (&Manager{}).WaitDelivery(context.Background()), ErrDeliveryIncomplete)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, (&Manager{}).WaitDelivery(ctx), context.Canceled)
	for _, config := range []Config{
		{BatchSink: func(*pipeline.PacketBatch) error { return nil }},
		{DurableSendNext: func(ctx context.Context, _ data.DataService_StreamPacketsClient, _ func(context.Context) error) (uint64, error) {
			<-ctx.Done()
			return 0, ctx.Err()
		}},
	} {
		manager, _, _, cleanup := newDeliveryManager(t, config, 1)
		require.ErrorIs(t, manager.WaitDelivery(context.Background()), ErrDeliveryUnsupported)
		cleanup()
	}
	manager, _, _, cleanup := newDeliveryManager(t, Config{}, 1)
	manager.SetStream(nil)
	require.ErrorIs(t, manager.WaitDelivery(context.Background()), ErrDeliveryIncomplete)
	cleanup()
	require.ErrorIs(t, manager.WaitDelivery(context.Background()), ErrDeliveryIncomplete)
}
