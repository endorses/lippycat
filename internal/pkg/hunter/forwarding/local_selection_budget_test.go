//go:build hunter || all

package forwarding

import (
	"testing"
	"time"
	"unsafe"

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
				packet.MatchedFilterIDs = []string{"withdrawn"}
				packet.DirectMatchedFilterIDs = []string{"withdrawn"}
				borrowed := packet.LocalSelection
				needed := uint64(len(packet.Data)) + borrowed.RetainedBytes() + 2*uint64(unsafe.Sizeof(""))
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

func TestFilterAttributionFitsAtSealAndBlockedSend(t *testing.T) {
	for _, withdraw := range []bool{false, true} {
		t.Run(map[bool]string{false: "unchanged", true: "reduced"}[withdraw], func(t *testing.T) {
			p := selectedRevalidationPacket()
			p.LocalSelection.Direct["surviving"] = [32]byte{2}
			p.MatchedFilterIDs = []string{"surviving", "withdrawn"}
			p.DirectMatchedFilterIDs = p.MatchedFilterIDs
			const slot = uint64(unsafe.Sizeof(""))
			cost := uint64(len(p.Data)) + p.LocalSelection.RetainedBytes() + 4*slot
			pool := payloadbudget.New(cost)
			queue := make(chan *pipeline.PacketBatch, 1)
			m := New(Config{BatchSize: 1, DeferAdmission: true, ForwardingPayloadPool: pool}, stats.New(), nil, t.Context(), queue)
			t.Cleanup(func() { require.NoError(t, m.Close()) })
			filter := &revalidationFilter{}
			filter.current.Store(true)
			m.SetApplicationFilter(filter)
			require.True(t, m.AddPacketToBatch(p))
			m.SendBatch()
			require.Len(t, queue, 1)
			batch := <-queue
			require.Equal(t, cost, pool.Snapshot().Bytes)
			stream := &holdingBlockedStream{recordingStream: recordingStream{ctx: t.Context()}, entered: make(chan struct{}), release: make(chan struct{})}
			m.SetStream(stream)
			filter.current.Store(!withdraw)
			done := make(chan bool, 1)
			go func() { done <- m.sendBatch(batch) }()
			defer close(stream.release)
			select {
			case <-stream.entered:
			case <-done:
				t.Fatal("send refused a fitting projection")
			case <-time.After(time.Second):
				t.Fatal("send did not reach blocked stream")
			}
			ids := []string{"surviving", "withdrawn"}
			if withdraw {
				cost -= 2 * slot
				ids = ids[:1]
			}
			require.Equal(t, cost, pool.Snapshot().Bytes)
			require.Equal(t, ids, p.MatchedFilterIDs)
			// The stream callback is still active until this test returns.
			t.Cleanup(func() { require.True(t, <-done); require.Zero(t, pool.Snapshot().Bytes) })
		})
	}
}

func TestFilterAttributionSendGrowthRefusalCountsMetadataOnly(t *testing.T) {
	p := &pipeline.PacketEnvelope{Data: []byte{1}, LocalSelection: &pipeline.LocalSelectionProof{RemoteMedia: [32]byte{1}},
		MatchedFilterIDs: []string{"a"}, InheritedMatchedFilterIDs: []string{"a"}}
	cost, err := p.CaptureEvidenceAdmissionBytes()
	require.NoError(t, err)
	pool := payloadbudget.New(cost + 1)
	collector := stats.New()
	queue := make(chan *pipeline.PacketBatch, 1)
	ids := []string{"a"}
	m := New(Config{BatchSize: 1, DeferAdmission: true, ForwardingPayloadPool: pool, ValidateRemoteMedia: func(*pipeline.PacketEnvelope, [32]byte) ([]string, bool) { return ids, true }}, collector, nil, t.Context(), queue)
	t.Cleanup(func() { require.NoError(t, m.Close()) })
	require.True(t, m.AddPacketToBatch(p))
	m.SendBatch()
	require.Len(t, queue, 1)
	require.Equal(t, cost+1, pool.Snapshot().Bytes)
	ids = []string{"a", "b"}
	stream := &sendErrorTestStream{recordingStream: recordingStream{ctx: t.Context()}, batches: make(chan *data.PacketBatch, 1)}
	m.SetStream(stream)
	require.True(t, m.sendBatch(<-queue))
	require.Empty(t, stream.batches)
	require.Zero(t, pool.Snapshot().Bytes)
	s := collector.ToProto(0)
	require.EqualValues(t, 1, s.PacketsDropped)
	require.EqualValues(t, 1, s.GetForwardingMetadataRefusedPacketProducts())
	require.Zero(t, s.GetSelectionRevalidationRejectedPacketProducts())
	require.Zero(t, s.GetForwardingPayloadRefusedPacketProducts())
	require.Zero(t, s.GetSendErrorPacketProducts())
}
