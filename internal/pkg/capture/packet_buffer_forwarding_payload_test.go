package capture

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/stretchr/testify/require"
)

func TestForwardingPayloadSurvivesInputHandoffUntilConsumerReleases(t *testing.T) {
	packet, _, n := sameSizePayloadPackets()
	pool := payloadbudget.New(n)
	pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 2, SIPCapacity: 2, InputPayloadBytes: 2 * n, ForwardingPayloadPool: pool})
	require.NoError(t, err)
	t.Cleanup(pb.Close)
	require.True(t, pb.Send(packet))
	received := <-pb.Receive()
	require.Eventually(t, func() bool { return pb.Snapshot().InputPayloadBytes == 0 }, time.Second, time.Millisecond)
	require.Equal(t, n, pool.Snapshot().Bytes)
	other, _, _ := sameSizePayloadPackets()
	require.False(t, pb.Send(other))
	// A forwarding owner takes an independent reference to the very same arrays.
	successor, err := pool.TryAcquire(received.OriginalRecord(), received.Packet.Data())
	require.NoError(t, err)
	received.ReleaseForwardingPayload()
	received.ReleaseForwardingPayload()
	require.Equal(t, n, pool.Snapshot().Bytes)
	successor.Release()
	require.Zero(t, pool.Snapshot().Bytes)
	require.True(t, pb.Send(other))
	pb.Close()
	_, err = pb.DiscardClosedOutput()
	require.NoError(t, err)
	require.Zero(t, pool.Snapshot().Bytes)
}
func TestForwardingByteBlockedAdmissionJoinsCloseAndCloseInputs(t *testing.T) {
	for _, closeInputs := range []bool{false, true} {
		t.Run(map[bool]string{false: "close", true: "close_inputs"}[closeInputs], func(t *testing.T) {
			packet, _, n := sameSizePayloadPackets()
			pool := payloadbudget.New(n)
			holder, err := pool.TryAcquire(nil, make([]byte, n))
			require.NoError(t, err)
			defer holder.Release()
			pb := manualPayloadBuffer(t, 2, 2, 0)
			pb.forwardingPayload = pool
			pb.tcpEnqueueGate.init()
			result := make(chan error, 1)
			go func() { result <- pb.SendBlockingContext(context.Background(), packet) }()
			require.Eventually(t, func() bool { return len(pb.tcpEnqueueGate.held) == 1 }, time.Second, time.Millisecond)
			closed := make(chan struct{})
			go func() {
				if closeInputs {
					pb.CloseInputs()
				} else {
					// Select terminal context cancellation before waking admission;
					// CloseInputs below independently checks graceful closure.
					pb.cancel()
					pb.Close()
				}
				close(closed)
			}()
			select {
			case err := <-result:
				if closeInputs {
					require.ErrorIs(t, err, ErrPacketBufferClosed)
				} else {
					require.ErrorIs(t, err, context.Canceled)
				}
				require.NotErrorIs(t, err, payloadbudget.ErrClosed)
			case <-time.After(time.Second):
				t.Fatal("byte-blocked sender outlived input retirement")
			}
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Fatal("retirement did not join sender")
			}
			require.Equal(t, n, pool.Snapshot().Bytes, "retirement must not revoke another owner")
		})
	}
}

func TestForwardingPayloadIndependentPoolClosureRemainsDistinct(t *testing.T) {
	packet, _, n := sameSizePayloadPackets()
	pb := manualPayloadBuffer(t, 2, 2, 2*n)
	pb.forwardingPayload = payloadbudget.New(n)
	pb.forwardingPayload.CloseAdmission()
	err := pb.SendBlockingContext(t.Context(), packet)
	require.ErrorIs(t, err, payloadbudget.ErrClosed)
	require.NotErrorIs(t, err, ErrPacketBufferClosed)
	require.NoError(t, pb.sendUnavailable(t.Context()))
	require.Zero(t, pb.Len())
	require.Zero(t, pb.Snapshot().InputPayloadBytes)
	require.Zero(t, pb.forwardingPayload.Snapshot().Bytes)
	requireNoAdmissionLoss(t, pb)
}
func TestForwardingPayloadCleanupDoesNotRequireInputPool(t *testing.T) {
	packet, _, n := sameSizePayloadPackets()
	pb := manualPayloadBuffer(t, 2, 2, 0)
	pool := payloadbudget.New(n)
	pb.forwardingPayload = pool
	require.True(t, pb.Send(packet))
	require.Equal(t, n, pool.Snapshot().Bytes)
	pb.Close()
	require.Zero(t, pool.Snapshot().Bytes)
}

func TestDiscardClosedOutputNeverAcknowledgesAbandonedDrainMarker(t *testing.T) {
	packet, _, n := sameSizePayloadPackets()
	pool := payloadbudget.New(n)
	pb, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 2, SIPCapacity: 2, OutputCapacity: 2, ForwardingPayloadPool: pool})
	require.NoError(t, err)
	t.Cleanup(pb.Close)
	require.NoError(t, pb.SendBlockingContext(t.Context(), packet))
	// The real drain path inserts its marker after the unprocessed source record.
	// No consumer exists: only final-owner abandonment will remove these values.
	barrier := &packetDrainBarrier{ctx: t.Context(), emitted: make(chan struct{}), consumed: make(chan struct{})}
	drained := make(chan error, 1)
	go func() { drained <- pb.drain(t.Context(), barrier) }()
	select {
	case <-barrier.emitted:
	case <-time.After(time.Second):
		t.Fatal("drain marker was not emitted")
	}
	pb.cancel()
	discarded, err := pb.DiscardClosedOutput()
	require.NoError(t, err)
	require.EqualValues(t, 1, discarded, "markers must not be counted as source records")
	require.Zero(t, pool.Snapshot().Bytes)
	select {
	case <-barrier.consumed:
		t.Fatal("abandonment acknowledged unprocessed predecessors")
	default:
	}
	select {
	case err := <-drained:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("buffer cancellation did not release drain waiter")
	}
	discarded, err = pb.DiscardClosedOutput()
	require.NoError(t, err)
	require.Zero(t, discarded)
}
