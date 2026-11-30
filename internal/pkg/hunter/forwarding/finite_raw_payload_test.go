//go:build hunter || all

package forwarding

import (
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestFiniteRawPoolPressurePublishesPartialBatch(t *testing.T) {
	for _, metadataPressure := range []bool{false, true} {
		t.Run(map[bool]string{false: "raw_admission", true: "metadata_admission"}[metadataPressure], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				first, second := replayQueuePacket(t, 1), replayQueuePacket(t, 2)
				firstInfo, secondInfo := captureadapter.ToPacketInfo(first), captureadapter.ToPacketInfo(second)
				rawBytes := uint64(len(firstInfo.Packet.Data()))
				metadata := protocolmeta.Enrich(firstInfo.Packet, nil, false)
				metadataBytes, err := grpcadapter.MetadataReservationBytes(metadata)
				require.NoError(t, err)
				require.Positive(t, metadataBytes)
				limit := rawBytes + metadataBytes
				if metadataPressure {
					limit += uint64(len(secondInfo.Packet.Data()))
				}
				pool := payloadbudget.New(limit)
				buffer, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{
					RegularCapacity: 2, InputPayloadBytes: limit, ForwardingPayloadPool: pool,
					FiniteForwardingBackpressure: true,
				})
				require.NoError(t, err)
				defer buffer.Close()
				queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
				stats := &flowStats{}
				producer, err := NewChecked(Config{BatchSize: 10, BatchTimeout: time.Hour, HunterID: "edge", FiniteReplayQueue: queue,
					ForwardingPayloadPool: pool}, stats, testPacketBufferProvider{buffer}, t.Context(), queue.batches)
				require.NoError(t, err)
				defer func() { require.NoError(t, producer.Close()) }()
				sender, stream, stop := newFiniteReplaySender(t, queue, stats, packetwire.OfflineProvenanceVersion)
				defer stop()
				sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
				sender.ReleaseAdmission()
				started := time.Now()
				var wg sync.WaitGroup
				wg.Add(1)
				go producer.ForwardPackets(&wg)
				require.NoError(t, buffer.SendBlockingContext(t.Context(), firstInfo))
				synctest.Wait()
				require.EqualValues(t, 1, len(producer.currentBatch))
				inputDone := make(chan error, 1)
				go func() { inputDone <- buffer.SendBlockingContext(t.Context(), secondInfo) }()
				synctest.Wait()
				require.Len(t, queue.batches, 1, "pool pressure must seal the preceding partial batch")
				require.Empty(t, stream.batches)
				require.Zero(t, stats.GetDropped())
				require.False(t, queue.Incomplete())
				require.Len(t, inputDone, map[bool]int{false: 0, true: 1}[metadataPressure])
				sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
				require.NoError(t, <-inputDone)
				buffer.CloseInputs()
				wg.Wait()
				require.NoError(t, sender.WaitDelivery(t.Context()))
				requireReplayQueueBatch(t, <-stream.batches, 1, first)
				requireReplayQueueBatch(t, <-stream.batches, 2, second)
				require.Zero(t, time.Since(started), "progress must not depend on the batch timer")
				require.Zero(t, stats.GetDropped())
				require.Zero(t, pool.Snapshot().Bytes)
			})
		})
	}
}

func TestFiniteRawPoolWaitRevalidatesAuthorityBeforePublishing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		packet := captureadapter.ToPacketInfo(replayQueuePacket(t, 1))
		rawBytes := uint64(len(packet.Packet.Data()))
		metadataBytes, err := grpcadapter.MetadataReservationBytes(protocolmeta.Enrich(packet.Packet, nil, false))
		require.NoError(t, err)
		pool := payloadbudget.New(rawBytes + metadataBytes)
		occupied, err := pool.TryCredit(metadataBytes)
		require.NoError(t, err)
		defer occupied.Close()
		buffer, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{
			RegularCapacity: 2, InputPayloadBytes: rawBytes, ForwardingPayloadPool: pool,
			FiniteForwardingBackpressure: true,
		})
		require.NoError(t, err)
		defer buffer.Close()
		allowed := atomic.Bool{}
		allowed.Store(true)
		queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
		collector := stats.New()
		producer, err := NewChecked(Config{BatchSize: 1, BatchTimeout: time.Hour, HunterID: "edge", FiniteReplayQueue: queue,
			ForwardingPayloadPool: pool, CaptureAllowed: func(time.Time) bool { return allowed.Load() }},
			collector, testPacketBufferProvider{buffer}, t.Context(), queue.batches)
		require.NoError(t, err)
		defer func() { require.NoError(t, producer.Close()) }()
		var wg sync.WaitGroup
		wg.Add(1)
		go producer.ForwardPackets(&wg)
		require.NoError(t, buffer.SendBlockingContext(t.Context(), packet))
		synctest.Wait()
		require.Zero(t, collector.GetDropped(), "the selected packet should be waiting for capacity")
		require.NoError(t, producer.WithCaptureBoundary(func() error { allowed.Store(false); return nil }))
		occupied.Close()
		buffer.CloseInputs()
		wg.Wait()
		require.Empty(t, queue.batches)
		require.False(t, queue.Incomplete(), "authority refusal is deliberate")
		require.EqualValues(t, 1, collector.GetDropped())
		require.NotNil(t, collector.ToProto(0).ForwardingPayloadRefusedPacketProducts)
		require.Zero(t, collector.ToProto(0).GetForwardingPayloadRefusedPacketProducts())
		require.Zero(t, pool.Snapshot().Bytes)
	})
}

func TestFiniteRawSenderRevalidatesAuthorityAfterFlowPause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
		stats := &flowStats{}
		producer := newFiniteReplayProducer(t, t.Context(), queue, stats)
		defer func() { require.NoError(t, producer.Close()) }()
		sender, stream, stop := newFiniteReplaySender(t, queue, stats, packetwire.OfflineProvenanceVersion)
		defer stop()
		allowed := atomic.Bool{}
		allowed.Store(true)
		sender.config.CaptureAllowed = func(time.Time) bool { return allowed.Load() }
		sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE})
		sender.ReleaseAdmission()
		require.True(t, producer.AddPacketToBatch(replayQueuePacket(t, 1)))
		producer.SendBatch()
		synctest.Wait()
		require.Len(t, queue.batches, 1)
		allowed.Store(false)
		sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
		require.NoError(t, sender.WaitDelivery(t.Context()))
		require.Empty(t, stream.batches)
		require.EqualValues(t, 1, stats.GetDropped())
		require.False(t, queue.Incomplete(), "expired authority is a deliberate refusal")
	})
}

func TestFiniteRawCoexistenceIncludesSelectedFragmentDirectoryAndBytes(t *testing.T) {
	packet := replayQueuePacket(t, 1)
	frame := []byte{1, 2, 3}
	group, err := packetview.NewFragmentOriginals([]packetview.FragmentRecord{{Data: frame, Capture: gopacket.CaptureInfo{Length: 3, CaptureLength: 3}}})
	require.NoError(t, err)
	packet.FragmentOriginals = group
	required := uint64(len(packet.Data) + len(group.Data()))
	for _, limit := range []uint64{required - 1, required} {
		pool := payloadbudget.New(limit)
		buffer, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{RegularCapacity: 1, InputPayloadBytes: limit, ForwardingPayloadPool: pool, FiniteForwardingBackpressure: true})
		require.NoError(t, err)
		m := &Manager{config: Config{ForwardingPayloadPool: pool}}
		err = m.checkFiniteRawCoexistence(buffer, packet, nil)
		if limit < required {
			require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
		} else {
			require.NoError(t, err)
		}
		buffer.Close()
		require.Zero(t, pool.Snapshot().Bytes)
	}
}

func TestObservedForwardingMetadataRefusalIncludedOnceInLegacyAndBatch(t *testing.T) {
	raw := captureadapter.ToPacketInfo(replayQueuePacket(t, 1))
	pool := payloadbudget.New(1 << 16)
	buffer, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{RegularCapacity: 2})
	require.NoError(t, err)
	t.Cleanup(buffer.Close)
	collector := stats.New()
	require.Nil(t, collector.ToProto(0).ForwardingMetadataRefusedPacketProducts)
	published := make(chan *pipeline.PacketBatch, 1)
	manager, err := NewChecked(Config{BatchSize: 1, ForwardingPayloadPool: pool, BatchSink: func(b *pipeline.PacketBatch) error { published <- b; return nil }}, collector, testPacketBufferProvider{buffer}, t.Context(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, manager.Close()) })
	before := collector.ToProto(0)
	require.NotNil(t, before.ForwardingMetadataRefusedPacketProducts)
	hold, err := pool.TryCredit(pool.Snapshot().Limit)
	require.NoError(t, err)
	defer hold.Close()
	var wg sync.WaitGroup
	wg.Add(1)
	go manager.ForwardPackets(&wg)
	require.NoError(t, buffer.SendBlockingContext(t.Context(), raw))
	require.Eventually(t, func() bool { return collector.GetDropped() == 1 }, time.Second, time.Millisecond)
	hold.Close()
	require.NoError(t, buffer.SendBlockingContext(t.Context(), raw))
	buffer.CloseInputs()
	wg.Wait()
	batch := <-published
	require.True(t, batch.Stats.ForwardingMetadataRefusedPacketProductsKnown)
	require.EqualValues(t, 1, batch.Stats.ForwardingMetadataRefusedPacketProducts)
	require.Zero(t, batch.Stats.ForwardingPayloadRefusedPacketProducts)
	require.EqualValues(t, 1, batch.Stats.BatchChannelDrops)
	require.Zero(t, before.GetForwardingMetadataRefusedPacketProducts())
	require.EqualValues(t, 1, collector.ToProto(0).GetForwardingMetadataRefusedPacketProducts())
}
