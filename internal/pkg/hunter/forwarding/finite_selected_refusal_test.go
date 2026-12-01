//go:build hunter || all

package forwarding

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestFiniteSelectedRefusalKeepsQueueShutdownAndDestinationStagesIndependent(t *testing.T) {
	for _, path := range []string{"raw", "detached"} {
		for _, cause := range []struct {
			name            string
			decision        ProductionDecision
			wantShutdown    uint64
			wantDestination uint64
		}{
			{name: "shutdown", decision: ProductionShutdown, wantShutdown: 1},
			{name: "destination", decision: ProductionDestinationRefused, wantDestination: 1},
			{name: "unclassified", decision: ProductionRefused},
		} {
			t.Run(path+"/"+cause.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					first, candidate := replayQueuePacket(t, 1), replayQueuePacket(t, 2)
					pool := payloadbudget.New(uint64(len(first.Data)))
					buffer, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{
						RegularCapacity: 2, InputPayloadBytes: uint64(len(first.Data)),
						ForwardingPayloadPool: pool, FiniteForwardingBackpressure: true,
					})
					require.NoError(t, err)
					defer buffer.Close()
					q := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
					c := stats.New()
					c.EnableRawDestinationRefusalCounters()
					decision := ProductionAdmitted
					m, err := NewChecked(Config{
						BatchSize: 1, BatchTimeout: time.Hour, ForwardingPayloadPool: pool, FiniteReplayQueue: q,
						ProductionDecision: func() ProductionDecision { return decision },
					}, c, testPacketBufferProvider{buffer}, t.Context(), q.batches)
					require.NoError(t, err)
					defer func() { require.NoError(t, m.CloseForShutdown()) }()
					first.Source.CapturePolicyGeneration = m.captureGeneration
					candidate.Source.CapturePolicyGeneration = m.captureGeneration
					require.True(t, m.AddPacketToBatch(first))
					m.SendBatch()
					prefix := <-q.batches
					require.True(t, prefix.Stats.ShutdownDiscardedPacketProductsKnown)
					require.Zero(t, prefix.Stats.ShutdownDiscardedPacketProducts)
					require.True(t, prefix.Stats.RawDestinationRefusedPacketProductsKnown)
					require.Zero(t, prefix.Stats.RawDestinationRefusedPacketProducts)
					require.True(t, prefix.Stats.PrequeueBoundaryRefusedPacketProductsKnown)
					require.Zero(t, prefix.Stats.PrequeueBoundaryRefusedPacketProducts)
					var releases int
					candidate.ReleaseCaptureSelection = func() { releases++ }
					done := make(chan error, 1)
					go func() {
						if path == "raw" {
							m.admitFiniteRaw(buffer, candidate, nil)
							done <- nil
						} else {
							done <- m.PublishDetachedRetainedPacket(t.Context(), candidate, nil)
						}
					}()
					synctest.Wait()
					require.Empty(t, done, "the admitted prefix holds all available bytes")
					decision = cause.decision
					releasePayloads(prefix.Packets)
					if err := <-done; path == "raw" {
						require.NoError(t, err)
					} else {
						require.ErrorIs(t, err, ErrCaptureProvenance)
					}
					after := c.ToProto(0)
					require.Zero(t, after.GetCaptureQueueRetiredPacketProducts())
					require.Equal(t, cause.wantShutdown, after.GetShutdownDiscardedPacketProducts())
					require.Equal(t, proto.Uint64(cause.wantDestination), after.RawDestinationRefusedPacketProducts)
					require.Equal(t, 1, releases)
					// A later capture input reaches the same gate before selection.
					// It has its own queue retirement, including at the same cutoff.
					var workers sync.WaitGroup
					workers.Add(1)
					go m.ForwardPackets(&workers)
					require.NoError(t, buffer.SendBlockingContext(t.Context(), captureadapter.ToPacketInfo(replayQueuePacket(t, 3))))
					buffer.CloseInputs()
					workers.Wait()
					require.NoError(t, m.CloseForShutdown())
					require.NoError(t, m.CloseForShutdown())
					final := c.ToProto(0)
					require.EqualValues(t, 1, final.GetCaptureQueueRetiredPacketProducts())
					require.Equal(t, after.GetShutdownDiscardedPacketProducts(), final.GetShutdownDiscardedPacketProducts())
					require.Equal(t, after.RawDestinationRefusedPacketProducts, final.RawDestinationRefusedPacketProducts)
					require.Equal(t, prefix.Stats.CounterEpoch, final.CounterEpoch)
					require.EqualValues(t, 1, final.GetSelectedPacketProducts(), "only the sealed prefix reached final selection")
					require.Zero(t, prefix.Stats.ShutdownDiscardedPacketProducts)
					require.Zero(t, prefix.Stats.RawDestinationRefusedPacketProducts)
					require.Zero(t, final.GetRetirementDiscards())
					require.Zero(t, final.PacketsDropped)
					require.Zero(t, final.GetPrequeueBoundaryRefusedPacketProducts())
					require.Zero(t, final.GetQueuedBoundaryRefusedPacketProducts())
					require.Empty(t, q.batches)
					require.False(t, q.Incomplete())
					require.Zero(t, pool.Snapshot().Bytes)
				})
			})
		}
	}
}
