package capture

import (
	"context"
	"testing"
	"testing/synctest"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/stretchr/testify/require"
)

func TestFiniteForwardingWaitsForRawReleaseThenReportsPoolPressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, second, size := sameSizePayloadPackets()
		pool := payloadbudget.New(2 * size)
		pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{
			RegularCapacity: 2, InputPayloadBytes: 2 * size, ForwardingPayloadPool: pool,
			FiniteForwardingBackpressure: true,
		})
		require.NoError(t, err)
		defer pb.Close()
		require.NoError(t, pb.SendBlockingContext(t.Context(), first))
		received := <-pb.Receive()
		result := make(chan error, 1)
		go func() { result <- pb.SendBlockingContext(t.Context(), second) }()
		synctest.Wait()
		require.Empty(t, result, "dequeue must not retire the in-flight raw owner")
		require.Empty(t, pb.FiniteForwardingPressure(), "both originals would otherwise fit")
		// A distinct downstream owner occupies the entire allowance when the
		// first raw holder retires. Its later release must wake the input.
		firstSuccessor, err := pool.TryAcquire(nil, received.Packet.Data())
		require.NoError(t, err)
		defer firstSuccessor.Release()
		third, err := pool.TryAcquire(nil, make([]byte, size))
		require.NoError(t, err)
		defer third.Release()
		received.ReleaseForwardingPayload()
		<-pb.FiniteForwardingPressure()
		require.Empty(t, result)
		third.Release()
		require.NoError(t, <-result)
		got := <-pb.Receive()
		received.ReleaseForwardingPayload()
		require.Equal(t, 2*size, pool.Snapshot().Bytes, "an old release cannot retire the new raw holder")
		firstSuccessor.Release()
		got.ReleaseForwardingPayload()
		require.Zero(t, pool.Snapshot().Bytes)
		requireNoAdmissionLoss(t, pb)
	})
}

func TestFiniteForwardingRawWaitStopsWithContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, second, size := sameSizePayloadPackets()
		pool := payloadbudget.New(size)
		pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{
			RegularCapacity: 2, InputPayloadBytes: 2 * size, ForwardingPayloadPool: pool,
			FiniteForwardingBackpressure: true,
		})
		require.NoError(t, err)
		defer pb.Close()
		require.NoError(t, pb.SendBlockingContext(t.Context(), first))
		received := <-pb.Receive()
		defer received.ReleaseForwardingPayload()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() { result <- pb.SendBlockingContext(ctx, second) }()
		synctest.Wait()
		require.Empty(t, result)
		cancel()
		require.ErrorIs(t, <-result, context.Canceled)
		require.Equal(t, size, pool.Snapshot().Bytes)
		requireNoAdmissionLoss(t, pb)
	})
}

func TestProcessedFiniteInputReleasesBytesAndKeepsReaderGate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, second, size := sameSizePayloadPackets()
		pool := payloadbudget.New(size)
		buffer, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{
			RegularCapacity: 2, InputPayloadBytes: 2 * size, ForwardingPayloadPool: pool,
			FiniteForwardingBackpressure: true,
		})
		require.NoError(t, err)
		defer buffer.Close()
		require.NoError(t, buffer.SendBlockingContext(t.Context(), first))
		input := <-buffer.Receive()
		result := make(chan error, 1)
		go func() { result <- buffer.SendBlockingContext(t.Context(), second) }()
		input.ReleaseProcessedForwardingBytes()
		synctest.Wait()
		require.Empty(t, result)
		require.Zero(t, pool.Snapshot().Bytes)
		bytes, err := buffer.FiniteForwardingUnion(second.Packet.Data())
		require.NoError(t, err)
		require.Equal(t, size, bytes)
		input.ReleaseForwardingPayload()
		require.NoError(t, <-result)
		next := <-buffer.Receive()
		input.ReleaseProcessedForwardingBytes()
		require.Equal(t, size, pool.Snapshot().Bytes)
		next.ReleaseForwardingPayload()
		require.Zero(t, pool.Snapshot().Bytes)
	})
}
