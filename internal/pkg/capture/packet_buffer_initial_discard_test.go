package capture

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestInitialDiscardCoversBothLanesOutputAndIncidentalMarkers(t *testing.T) {
	pb := newBarrierTestBuffer(t)
	reservation, err := pb.ReserveInitialDiscard()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reservation.Close()) })
	incidental := &packetDrainBarrier{consumed: make(chan struct{})}
	pb.mergedCh <- PacketInfo{drainBarrier: incidental}
	for range 3 {
		pb.ch <- PacketInfo{Interface: "regular"}
		pb.sipCh <- PacketInfo{Interface: "sip"}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	discarded, err := reservation.Discard(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 6, discarded, "an unrelated control marker cannot finish the discard")
	require.EqualValues(t, 6, pb.Snapshot().RetiredPacketProducts)
	require.Zero(t, pb.GetDropped())
	require.Zero(t, pb.GetSIPDropped())
	again, err := reservation.Discard(ctx)
	require.NoError(t, err)
	require.Zero(t, again)
	require.EqualValues(t, 6, pb.Snapshot().RetiredPacketProducts, "empty repeat and control markers never recount products")
	select {
	case <-incidental.consumed:
	default:
		t.Fatal("incidental control marker was not acknowledged")
	}
	require.NoError(t, reservation.Close())
	require.NoError(t, pb.SendBlockingContext(t.Context(), PacketInfo{Interface: "published"}))
	packet := <-pb.Receive()
	require.False(t, packet.RunDrainBarrier())
	require.Equal(t, "published", packet.Interface)
}

func TestInitialDiscardReservationExcludesFirstConsumer(t *testing.T) {
	pb := newBarrierTestBuffer(t)
	reservation, err := pb.ReserveInitialDiscard()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reservation.Close()) })
	entered := make(chan struct{})
	received := make(chan (<-chan PacketInfo), 1)
	go func() { close(entered); received <- pb.Receive() }()
	<-entered
	select {
	case <-received:
		t.Fatal("Receive exposed output during startup ownership")
	default:
	}
	require.NoError(t, reservation.Close())
	require.Equal(t, (<-chan PacketInfo)(pb.mergedCh), <-received)
	_, err = pb.ReserveInitialDiscard()
	require.ErrorContains(t, err, "already has a consumer")
}

func TestInitialDiscardRejectsClaimedOutputWithoutRemovingPackets(t *testing.T) {
	pb := newBarrierTestBuffer(t)
	output := pb.Receive()
	require.NoError(t, pb.SendBlockingContext(t.Context(), PacketInfo{Interface: "owned"}))
	_, err := pb.ReserveInitialDiscard()
	require.ErrorContains(t, err, "already has a consumer")
	require.Equal(t, "owned", (<-output).Interface)
}

func TestInitialDiscardCancellationJoinsHelperAndReleasesAdmission(t *testing.T) {
	pb := newBarrierTestBuffer(t)
	reservation, err := pb.ReserveInitialDiscard()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reservation.Close()) })
	_, err = reservation.Discard(context.Background())
	require.ErrorContains(t, err, "bounded context")
	ctx, cancel := context.WithCancel(t.Context())
	ctx, deadlineCancel := context.WithTimeout(ctx, time.Second)
	defer deadlineCancel()
	cancel()
	_, err = reservation.Discard(ctx)
	require.ErrorIs(t, err, context.Canceled)
	require.NoError(t, reservation.Close())
	require.NoError(t, pb.SendBlockingContext(t.Context(), PacketInfo{Interface: "after"}))
	for {
		packet := <-pb.Receive()
		if !packet.RunDrainBarrier() {
			require.Equal(t, "after", packet.Interface)
			break
		}
	}
	_, err = reservation.Discard(ctx)
	require.ErrorContains(t, err, "closed")
}

func TestInitialDiscardCancellationWhileMarkerAdmissionIsBlocked(t *testing.T) {
	pb := newBarrierTestBuffer(t)
	reservation, err := pb.ReserveInitialDiscard()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reservation.Close()) })
	require.NoError(t, pb.lockEnqueue(t.Context()))
	incidental := &packetDrainBarrier{consumed: make(chan struct{})}
	pb.mergedCh <- PacketInfo{drainBarrier: incidental}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := reservation.Discard(ctx); done <- err }()
	<-incidental.consumed // The discard consumer is running; its own marker is blocked.
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
	pb.tcpEnqueueGate.unlock()
	require.NoError(t, reservation.Close())
	require.NoError(t, pb.SendBlockingContext(t.Context(), PacketInfo{Interface: "after-blocked-discard"}))
	require.Equal(t, "after-blocked-discard", (<-pb.Receive()).Interface)
}
