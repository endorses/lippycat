//go:build hunter || all

package forwarding

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func forwardingContributors(t *testing.T, packet *pipeline.PacketEnvelope) uint64 {
	t.Helper()
	var total uint64
	for i, size := range []int{20, 25} {
		raw := make([]byte, size)
		info := gopacket.CaptureInfo{Timestamp: packet.CaptureTime, CaptureLength: size, Length: size}
		original, err := packetview.NewOriginalRecord(raw, layers.LinkTypeEthernet, info, packetview.Recipe{Version: packetview.Version})
		require.NoError(t, err)
		packet.TCPOriginals = append(packet.TCPOriginals, original)
		packet.TCPOriginalOrdinals = append(packet.TCPOriginalOrdinals, uint64(i))
		total += uint64(size)
	}
	return total
}

func TestDetachedTCPOriginalsRequireWholeForwardingAllowance(t *testing.T) {
	for _, fit := range []bool{false, true} {
		t.Run(map[bool]string{false: "refused", true: "exact fit"}[fit], func(t *testing.T) {
			packet := replayQueuePacket(t, 1)
			contributorBytes := forwardingContributors(t, packet)
			limit := uint64(len(packet.Data)) + contributorBytes
			if !fit {
				limit--
			}
			pool := payloadbudget.New(limit)
			queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
			collector := stats.New()
			m, err := NewChecked(Config{BatchSize: 8, BatchTimeout: time.Hour, FiniteReplayQueue: queue, PreserveTCPOriginals: true, ForwardingPayloadPool: pool}, collector, nil, t.Context(), queue.batches)
			require.NoError(t, err)
			defer func() { require.NoError(t, m.Close()) }()
			packet.Source.CapturePolicyGeneration = m.captureGeneration
			releases := 0
			packet.ReleaseRetainedPacket = func() { releases++ }
			err = m.PublishDetachedRetainedPacket(t.Context(), packet, nil)
			if fit {
				require.NoError(t, err)
				m.SendBatch()
				require.Len(t, queue.batches, 1)
				batch := <-queue.batches
				require.Len(t, batch.Packets[0].TCPOriginals, 2)
				require.Equal(t, limit, pool.ReservationSnapshot().BackingBytes)
				require.Zero(t, releases)
				batch.ReleaseForwardingPayload()
			} else {
				require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
				require.Empty(t, queue.batches)
				require.True(t, queue.Incomplete())
				require.EqualValues(t, 1, collector.ToProto(0).GetForwardingPayloadRefusedPacketProducts())
			}
			packet.ReleaseForwardingPayload()
			require.Equal(t, 1, releases)
			require.Zero(t, pool.Snapshot().Bytes)
		})
	}
}

func TestDetachedTCPContributorsCannotWaitForOwnFiniteRawHolder(t *testing.T) {
	input, product := replayQueuePacket(t, 1), replayQueuePacket(t, 2)
	contributorBytes := forwardingContributors(t, product)
	limit := uint64(len(input.Data)+len(product.Data)) + contributorBytes - 1
	pool := payloadbudget.New(limit)
	buffer, err := capture.NewPacketBufferWithConfig(t.Context(), capture.PacketBufferConfig{
		RegularCapacity: 1, InputPayloadBytes: limit, ForwardingPayloadPool: pool, FiniteForwardingBackpressure: true,
	})
	require.NoError(t, err)
	defer buffer.Close()
	require.NoError(t, buffer.SendBlockingContext(t.Context(), captureadapter.ToPacketInfo(input)))
	held := <-buffer.Receive()
	defer held.ReleaseForwardingPayload()
	queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
	m, err := NewChecked(Config{BatchSize: 8, BatchTimeout: time.Hour, FiniteReplayQueue: queue, PreserveTCPOriginals: true, ForwardingPayloadPool: pool}, stats.New(), testPacketBufferProvider{buffer}, t.Context(), queue.batches)
	require.NoError(t, err)
	defer func() { require.NoError(t, m.Close()) }()
	product.Source.CapturePolicyGeneration = m.captureGeneration
	releases := 0
	product.ReleaseRetainedPacket = func() { releases++ }
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err = m.PublishDetachedRetainedPacket(context.WithValue(ctx, finiteRawHolderKey{}, buffer), product, nil)
	require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
	require.NoError(t, ctx.Err())
	require.Equal(t, 1, releases)
	require.Empty(t, queue.batches)
	require.EqualValues(t, len(input.Data), pool.Snapshot().Bytes)
	held.ReleaseProcessedForwardingBytes()
	held.ReleaseForwardingPayload()
	require.Zero(t, pool.Snapshot().Bytes)
}
