//go:build hunter || all

package forwarding

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func TestDequeuedCaptureGateRefusalReportsOnlyObservedCause(t *testing.T) {
	for _, gate := range []string{"production", "capture", "shutdown", "blocked"} {
		t.Run(gate, func(t *testing.T) {
			pool := payloadbudget.New(4096)
			buffer, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{
				RegularCapacity: 2, InputPayloadBytes: 4096, ForwardingPayloadPool: pool})
			require.NoError(t, err)
			t.Cleanup(buffer.Close)
			collector := hunterstats.New()
			collector.EnableRawDestinationRefusalCounters()
			clock := observationclock.NewReplay()
			var productionCalls, captureCalls, derivedCalls, handoffs atomic.Int32
			refused := make(chan struct{})
			manager := New(Config{BatchSize: 1, BatchTimeout: time.Hour,
				ProductionDecision: func() ProductionDecision {
					productionCalls.Add(1)
					if gate != "capture" {
						close(refused)
						switch gate {
						case "shutdown":
							return ProductionShutdown
						case "blocked":
							return ProductionDestinationRefused
						default:
							return ProductionRefused
						}
					}
					return ProductionAdmitted
				},
				CaptureAllowed: func(time.Time) bool { captureCalls.Add(1); close(refused); return false },
				LearnedCapture: func(capture.PacketInfo) (*pipeline.PacketEnvelope, error) {
					derivedCalls.Add(1)
					return nil, nil
				},
				BatchSink: func(*pipeline.PacketBatch) error { handoffs.Add(1); return nil },
			}, collector, testPacketBufferProvider{buffer}, t.Context(), nil)
			manager.SetApplicationFilter(&observationFilter{clock})
			native := &productionAdmissionProcessor{}
			manager.SetPacketProcessor(native)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })
			info := sipPacketInfo(t)
			info.ObservationTime, info.ObservationTimeKnown = time.Unix(100, 0), true
			require.True(t, buffer.Send(info))
			require.Positive(t, pool.Snapshot().Bytes)
			var workers sync.WaitGroup
			workers.Add(1)
			go manager.ForwardPackets(&workers)
			select {
			case <-refused:
			case <-time.After(time.Second):
				t.Fatal("capture gate did not observe the queued record")
			}
			buffer.CloseInputs()
			workers.Wait()
			require.EqualValues(t, 1, productionCalls.Load())
			if gate != "capture" {
				require.Zero(t, captureCalls.Load())
				require.True(t, clock.Now().IsZero())
			} else {
				require.EqualValues(t, 1, captureCalls.Load())
				require.Equal(t, info.ObservationTime, clock.Now(), "capture authority retains the existing pre-gate observation advance")
			}
			require.Zero(t, native.calls.Load())
			require.Zero(t, derivedCalls.Load())
			require.Zero(t, handoffs.Load())
			require.Zero(t, pool.Snapshot().Bytes)
			require.Zero(t, pool.Snapshot().Allocations)
			require.Zero(t, buffer.Snapshot().InputPayloadBytes)
			require.Zero(t, buffer.GetDropped())
			require.EqualValues(t, 1, collector.GetCaptureQueueRetiredPacketProducts())
			require.Zero(t, collector.GetDropped(), "this boundary previously contributed no legacy drop")
			require.Zero(t, collector.GetQueuedBoundaryRefusedPacketProducts())
			require.Zero(t, collector.GetRetirementDiscards())
			snapshot := collector.ToProto(0)
			require.NotNil(t, snapshot.CaptureQueueShutdownRefusedPacketProducts)
			require.NotNil(t, snapshot.CaptureQueueDestinationRefusedPacketProducts)
			var shutdown, destination uint64
			switch gate {
			case "shutdown":
				shutdown = 1
			case "blocked":
				destination = 1
			}
			require.Equal(t, shutdown, snapshot.GetCaptureQueueShutdownRefusedPacketProducts())
			require.Equal(t, destination, snapshot.GetCaptureQueueDestinationRefusedPacketProducts())
			require.Zero(t, snapshot.GetRawDestinationRefusedPacketProducts())
			require.Zero(t, snapshot.GetShutdownDiscardedPacketProducts())
			require.Zero(t, snapshot.GetManagerRetirementDiscardedPacketProducts())
			require.Zero(t, snapshot.GetSelectedPacketProducts())
			require.NoError(t, manager.Close())
			require.NoError(t, manager.Close())
			require.EqualValues(t, 1, collector.GetCaptureQueueRetiredPacketProducts())
		})
	}
}

func TestQueuedProvenanceRefusalExcludesInitialAdmission(t *testing.T) {
	for _, cause := range []string{"generation", "authority"} {
		t.Run(cause, func(t *testing.T) {
			collector := hunterstats.New()
			pool := payloadbudget.New(100)
			allowed := true
			var handoffs, releases int
			manager := New(Config{BatchSize: 10, RequireCaptureProvenance: true,
				ForwardingPayloadPool: pool, CaptureAllowed: func(time.Time) bool { return allowed },
				ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return true },
				BatchSink:                func(*pipeline.PacketBatch) error { handoffs++; return nil }}, collector, nil, t.Context(), nil)
			t.Cleanup(func() { require.NoError(t, manager.Close()) })
			queued := packet()
			queued.Source.CapturePolicyGeneration = manager.captureGeneration
			queued.ReleaseCaptureSelection = func() { releases++ }
			_, err := manager.AddObservedPacket(queued)
			require.NoError(t, err)
			_, err = manager.AddObservedPacket(packet())
			require.ErrorIs(t, err, ErrCaptureProvenance)
			require.EqualValues(t, 1, collector.GetPrequeueBoundaryRefusedPacketProducts())
			require.Zero(t, collector.GetQueuedBoundaryRefusedPacketProducts())
			if cause == "generation" {
				manager.batchMu.Lock()
				manager.captureGeneration++
				manager.batchMu.Unlock()
			} else {
				allowed = false
			}
			manager.SendBatch()
			manager.SendBatch()
			queued.ReleaseForwardingPayload()
			queued.ReleaseLocalSelection()
			require.Equal(t, 1, releases)
			require.Zero(t, handoffs)
			require.Zero(t, pool.Snapshot().Bytes)
			require.EqualValues(t, 1, collector.GetPrequeueBoundaryRefusedPacketProducts())
			require.EqualValues(t, 1, collector.GetQueuedBoundaryRefusedPacketProducts())
			require.Zero(t, collector.GetSelectionRevalidationRejectedPacketProducts())
			require.EqualValues(t, 2, collector.GetDropped(), "initial refusal plus one queued boundary refusal")
		})
	}
}

func TestQueuedBoundarySenderRefusalAndReplacementSnapshots(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := hunterstats.New()
	pool := payloadbudget.New(100)
	queue := make(chan *pipeline.PacketBatch, 2)
	var current atomic.Bool
	current.Store(true)
	cfg := Config{BatchSize: 1, DeferAdmission: true, ForwardingPayloadPool: pool,
		ValidateCaptureSelection: func(*pipeline.PacketEnvelope) bool { return current.Load() }}
	old := New(cfg, collector, nil, ctx, queue)
	t.Cleanup(func() { cancel(); old.Wait(); require.NoError(t, old.Close()) })
	var releases atomic.Int32
	first := packet()
	first.CaptureSelectionProof = []byte("opaque authority")
	first.ReleaseCaptureSelection = func() { releases.Add(1) }
	_, err := old.AddObservedPacket(first)
	require.NoError(t, err)
	old.SendBatch()
	initial := <-queue
	require.True(t, initial.Stats.QueuedBoundaryRefusedPacketProductsKnown)
	require.Zero(t, initial.Stats.QueuedBoundaryRefusedPacketProducts)
	queue <- initial
	current.Store(false)
	stream := &revalidationReportStream{recordingStream: recordingStream{ctx: ctx}, batches: make(chan *data.PacketBatch, 1)}
	old.SetStream(stream)
	old.ReleaseAdmission()
	require.Eventually(t, func() bool { return collector.GetQueuedBoundaryRefusedPacketProducts() == 1 }, time.Second, time.Millisecond)
	cancel()
	old.Wait()
	require.NoError(t, old.Close())
	require.Zero(t, pool.Snapshot().Bytes)
	require.EqualValues(t, 1, releases.Load())
	require.Empty(t, stream.batches, "opaque queued refusal cannot call Send")
	require.Zero(t, collector.GetForwarded())
	require.Zero(t, collector.GetSelectionRevalidationRejectedPacketProducts())
	require.Zero(t, initial.Stats.QueuedBoundaryRefusedPacketProducts, "already sealed stats stay immutable")
	var nextBatch *pipeline.PacketBatch
	next := New(Config{BatchSize: 1, BatchSink: func(batch *pipeline.PacketBatch) error { nextBatch = batch; return nil }}, collector, nil, t.Context(), nil)
	t.Cleanup(func() { require.NoError(t, next.Close()) })
	next.AddPacketToBatch(packet())
	next.SendBatch()
	heartbeat := collector.ToProto(0)
	require.NotNil(t, nextBatch)
	require.EqualValues(t, 1, nextBatch.Stats.QueuedBoundaryRefusedPacketProducts)
	require.True(t, nextBatch.Stats.QueuedBoundaryRefusedPacketProductsKnown)
	require.Equal(t, heartbeat.GetQueuedBoundaryRefusedPacketProducts(), nextBatch.Stats.QueuedBoundaryRefusedPacketProducts)
	require.Equal(t, heartbeat.PacketsDropped, nextBatch.Stats.Dropped)
	require.Equal(t, heartbeat.CounterEpoch, nextBatch.Stats.CounterEpoch)
	require.Equal(t, heartbeat.GetCountersSaturated(), nextBatch.Stats.CountersSaturated)
}

type boundaryOnlyCollector struct {
	flowStats
	boundary atomic.Uint64
}

func (c *boundaryOnlyCollector) RecordQueuedBoundaryRefusedPacketProducts(n uint64) {
	c.boundary.Add(n)
	c.IncrementDropped(n)
}
func (c *boundaryOnlyCollector) GetQueuedBoundaryRefusedPacketProducts() uint64 {
	return c.boundary.Load()
}

func TestQueuedBoundaryLegacyCollectorsDoNotRelabelOrdinaryRefusal(t *testing.T) {
	collector := &boundaryOnlyCollector{}
	manager := New(Config{BatchSink: func(*pipeline.PacketBatch) error { return nil }}, collector, nil, t.Context(), nil)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	current := true
	ordinary := packet()
	ordinary.CurrentCaptureSelection = func() bool { return current }
	_, err := manager.AddObservedPacket(ordinary)
	require.NoError(t, err)
	current = false
	manager.SendBatch()
	require.Zero(t, collector.GetQueuedBoundaryRefusedPacketProducts())
	require.EqualValues(t, 1, collector.GetDropped())
	current = true
	opaque := packet()
	opaque.SelectionRevalidationOpaque = true
	opaque.CurrentCaptureSelection = func() bool { return current }
	_, err = manager.AddObservedPacket(opaque)
	require.NoError(t, err)
	current = false
	manager.SendBatch()
	require.EqualValues(t, 1, collector.GetQueuedBoundaryRefusedPacketProducts())
	require.EqualValues(t, 2, collector.GetDropped())
	var legacyBatch *pipeline.PacketBatch
	legacy := New(Config{BatchSink: func(batch *pipeline.PacketBatch) error { legacyBatch = batch; return nil }}, &flowStats{}, nil, t.Context(), nil)
	t.Cleanup(func() { require.NoError(t, legacy.Close()) })
	current = true
	refused := packet()
	refused.SelectionRevalidationOpaque = true
	refused.CurrentCaptureSelection = func() bool { return current }
	_, err = legacy.AddObservedPacket(refused)
	require.NoError(t, err)
	legacy.AddPacketToBatch(packet())
	current = false
	legacy.SendBatch()
	require.EqualValues(t, 1, legacy.statsCollector.GetDropped())
	require.False(t, legacyBatch.Stats.QueuedBoundaryRefusedPacketProductsKnown)
}
