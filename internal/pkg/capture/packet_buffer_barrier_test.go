package capture

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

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

func TestPacketBufferWithDrainedInputsHoldsAdmissionThroughPublication(t *testing.T) {
	pb := newBarrierTestBuffer(t)
	require.NoError(t, pb.SendBlockingContext(t.Context(), PacketInfo{Interface: "before"}))
	started, release := make(chan struct{}), make(chan struct{})
	finish := sync.OnceFunc(func() { close(release) })
	t.Cleanup(finish)
	done := make(chan error, 1)
	go func() {
		done <- pb.WithDrainedInputs(t.Context(), func() error {
			close(started)
			<-release
			return nil
		})
	}()
	require.Equal(t, "before", (<-pb.Receive()).Interface)
	marker := <-pb.Receive()
	require.True(t, marker.IsDrainBarrier())
	select {
	case <-started:
		t.Fatal("publication overtook a consumer predecessor")
	default:
	}
	require.True(t, marker.RunDrainBarrier())
	<-started
	// An armed sender cannot pass the gate, even though the merger and queues
	// have room. Cancel it without producing a stale input or recording loss.
	sendCtx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	require.ErrorIs(t, pb.SendBlockingContext(sendCtx, PacketInfo{Interface: "blocked"}), context.DeadlineExceeded)
	finish()
	require.NoError(t, <-done)
	require.NoError(t, pb.SendBlockingContext(t.Context(), PacketInfo{Interface: "after"}))
	require.Equal(t, "after", (<-pb.Receive()).Interface)
}

func TestPacketBufferWithDrainedInputsRefusesPublicationAfterInputFence(t *testing.T) {
	pb := newBarrierTestBuffer(t)
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- pb.WithDrainedInputs(t.Context(), func() error { close(started); return nil })
	}()
	marker := <-pb.Receive()
	require.True(t, marker.IsDrainBarrier())
	pb.CloseInputs()
	require.ErrorIs(t, <-done, ErrPacketBufferClosed)
	require.True(t, marker.RunDrainBarrier())
	select {
	case <-started:
		t.Fatal("publication ran after inputs closed")
	default:
	}
}
