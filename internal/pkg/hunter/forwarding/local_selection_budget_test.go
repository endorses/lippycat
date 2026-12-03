//go:build hunter || all

package forwarding

import (
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/stretchr/testify/require"
)

func TestLocalSelectionReservationThroughOrdinaryAndFiniteQueues(t *testing.T) {
	for _, path := range []string{"ordinary", "finite raw", "finite retained"} {
		for _, exact := range []bool{false, true} {
			t.Run(path+"/"+map[bool]string{false: "one byte short", true: "exact"}[exact], func(t *testing.T) {
				packet := selectedRevalidationPacket()
				borrowed := packet.LocalSelection
				needed := uint64(len(packet.Data)) + borrowed.RetainedBytes()
				var metadata *data.PacketMetadata
				if path == "finite retained" {
					metadata = &data.PacketMetadata{Info: "retained"}
					size, err := grpcadapter.MetadataReservationBytes(metadata)
					require.NoError(t, err)
					needed += size
				}
				limit := needed
				if !exact {
					limit--
				}
				pool := payloadbudget.New(limit)
				queue := make(chan *pipeline.PacketBatch, 1)
				cfg := Config{BatchSize: 1, ForwardingPayloadPool: pool}
				if path != "ordinary" {
					cfg.FiniteReplayQueue = NewFiniteReplayQueue(queue)
				}
				m := New(cfg, stats.New(), nil, t.Context(), queue)
				t.Cleanup(func() { require.NoError(t, m.Close()) })
				filter := new(revalidationFilter)
				filter.current.Store(true)
				m.applicationFilter = filter
				packet.Source.CapturePolicyGeneration = m.captureGeneration
				releases := 0
				packet.ReleaseCaptureSelection = func() { releases++ }
				switch path {
				case "ordinary":
					require.Equal(t, exact, m.AddPacketToBatch(packet))
					m.SendBatch()
				case "finite raw":
					buf, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{RegularCapacity: 1, InputPayloadBytes: limit, ForwardingPayloadPool: pool, FiniteForwardingBackpressure: true})
					require.NoError(t, err)
					defer buf.Close()
					m.admitFiniteRaw(buf, packet, nil)
				case "finite retained":
					err := m.PublishDetachedRetainedPacket(t.Context(), packet, metadata)
					if exact {
						require.NoError(t, err)
					} else {
						require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
					}
				}
				require.Equal(t, 1, releases)
				if !exact {
					require.Empty(t, queue)
					if cfg.FiniteReplayQueue != nil {
						require.ErrorIs(t, cfg.FiniteReplayQueue.deliveryError(), payloadbudget.ErrTooLarge)
					}
					require.Zero(t, pool.Snapshot().Bytes)
					return
				}
				require.Len(t, queue, 1)
				batch := <-queue
				delete(borrowed.Direct, "withdrawn")
				require.Equal(t, [32]byte{1}, batch.Packets[0].LocalSelection.Direct["withdrawn"])
				require.Equal(t, needed, pool.Snapshot().Bytes, "the source callback has ended but the queued proof remains charged")
				holder, err := pool.TryCredit(1)
				require.ErrorIs(t, err, payloadbudget.ErrFull)
				require.Nil(t, holder)
				batch.ReleaseForwardingPayload()
				require.Zero(t, pool.Snapshot().Bytes)
			})
		}
	}
}
