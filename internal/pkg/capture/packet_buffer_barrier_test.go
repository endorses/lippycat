package capture

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

func newBarrierTestBuffer(t *testing.T) *PacketBuffer {
	t.Helper()
	pb, err := NewPacketBufferWithConfig(context.Background(), PacketBufferConfig{RegularCapacity: 3, SIPCapacity: 3, OutputCapacity: 1})
	require.NoError(t, err)
	t.Cleanup(pb.Close)
	return pb
}

func TestPacketBufferDrainJoinsBothLanesAndConsumer(t *testing.T) {
	pb := newBarrierTestBuffer(t)
	// Fill both lanes while the merger can hold an additional in-flight packet.
	// These distinct values establish full coverage independently of SIP priority.
	for _, name := range []string{"regular-1", "regular-2", "regular-3"} {
		pb.ch <- PacketInfo{Interface: name}
	}
	for _, name := range []string{"sip-1", "sip-2", "sip-3"} {
		pb.sipCh <- PacketInfo{Interface: name}
	}
	before := pb.Snapshot()
	drained := make(chan error, 1)
	go func() { drained <- pb.Drain(t.Context()) }()
	var names []string
	for range 6 {
		packet := <-pb.Receive()
		require.False(t, packet.RunDrainBarrier(), "barrier cannot overtake a predecessor in either lane")
		names = append(names, packet.Interface)
	}
	require.ElementsMatch(t, []string{"regular-1", "regular-2", "regular-3", "sip-1", "sip-2", "sip-3"}, names)
	marker := <-pb.Receive()
	require.NotNil(t, marker.drainBarrier)
	require.Nil(t, marker.Packet)
	select {
	case err := <-drained:
		t.Fatalf("drain returned before consumer acknowledgement: %v", err)
	default:
	}
	// Admission after marker insertion stays behind it in the merged FIFO.
	require.NoError(t, pb.SendBlockingContext(t.Context(), PacketInfo{Interface: "after"}))
	require.True(t, marker.RunDrainBarrier())
	require.True(t, marker.RunDrainBarrier(), "acknowledgement is safe when copied or repeated")
	require.NoError(t, <-drained)
	after := <-pb.Receive()
	require.Equal(t, "after", after.Interface)
	require.False(t, after.RunDrainBarrier())
	require.Equal(t, before.RegularDropped, pb.Snapshot().RegularDropped)
	require.Equal(t, before.SIPDropped, pb.Snapshot().SIPDropped)
}

func TestPacketBufferDrainCancellationReleasesAdmission(t *testing.T) {
	pb := newBarrierTestBuffer(t)
	ctx, cancel := context.WithCancel(t.Context())
	drained := make(chan error, 1)
	go func() { drained <- pb.Drain(ctx) }()
	marker := <-pb.Receive()
	require.NotNil(t, marker.drainBarrier)
	cancel()
	require.ErrorIs(t, <-drained, context.Canceled)
	require.NoError(t, pb.SendBlockingContext(t.Context(), PacketInfo{Interface: "after-cancel"}))
	require.Equal(t, "after-cancel", (<-pb.Receive()).Interface)
	require.True(t, marker.RunDrainBarrier(), "late acknowledgement cannot block or resurrect a canceled request")
}

func TestPacketBufferDrainClosedInputsDoNotWaitForConsumer(t *testing.T) {
	pb := newBarrierTestBuffer(t)
	drained := make(chan error, 1)
	go func() { drained <- pb.Drain(t.Context()) }()
	marker := <-pb.Receive()
	require.NotNil(t, marker.drainBarrier)
	pb.CloseInputs()
	require.ErrorIs(t, <-drained, ErrPacketBufferClosed)
	require.True(t, marker.RunDrainBarrier())
	require.ErrorIs(t, pb.Drain(t.Context()), ErrPacketBufferClosed)
}

func TestPacketBufferDrainCancellationBeforeMergerProgress(t *testing.T) {
	pb := newBarrierTestBuffer(t)
	// Saturate output and inputs so the merger cannot service a control request.
	for range 3 {
		pb.ch <- PacketInfo{}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, pb.Drain(ctx), context.Canceled)
	for range 3 {
		packet := <-pb.Receive()
		require.False(t, packet.RunDrainBarrier())
	}
	require.NoError(t, pb.SendBlockingContext(t.Context(), PacketInfo{}))
	<-pb.Receive()
	require.False(t, errors.Is(pb.ctx.Err(), context.Canceled))
}
