package eventforwarding

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
)

func awaitEventDeadline(t *testing.T, clock *manualclock.Clock) {
	t.Helper()
	select {
	case <-clock.Scheduled:
	case <-time.After(time.Second):
		t.Fatal("event pacing deadline was not scheduled")
	}
}

func advanceEventPacingClock(t *testing.T, clock *manualclock.Clock, elapsed time.Duration) {
	t.Helper()
	require.Eventually(t, func() bool { return clock.AdvanceIfScheduled(elapsed) }, time.Second, time.Millisecond,
		"event pacing deadline was not live before advancing the clock")
}

func TestEventSlowDeadlinesKeepControlsResponsive(t *testing.T) {
	clock := manualclock.New()
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	producer, err := events.NewLiveProducer("sensor")
	require.NoError(t, err)
	client, err := New(Config{SourceNodeID: "sensor", ProducerSessionID: producer.SessionID(), SlowInterval: 100 * time.Millisecond, Clock: clock}, spool)
	require.NoError(t, err)
	enqueue := func(seq uint64) {
		batch, err := protoadapter.ToProtoBatch("sensor", producer.SessionID(), seq, []events.Event{negotiatedNTP(producer)}, nil, 1)
		require.NoError(t, err)
		_, err = client.Enqueue(batch)
		require.NoError(t, err)
	}
	enqueue(1)
	enqueue(2)
	sent := make(chan uint64, 8)
	stream := &fakeStream{controls: make(chan *eventsv1.EventIngressControl, 8), onSend: func(message *eventsv1.EventIngressMessage) {
		if b := message.GetBatch(); b != nil {
			sent <- b.BatchSequence
		}
	}}
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE, FlowControl: int32(data.FlowControl_FLOW_SLOW)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- client.Serve(ctx, stream, fakeStreamCancel(stream)) }()
	receive := func(want uint64) {
		t.Helper()
		select {
		case got := <-sent:
			require.Equal(t, want, got)
		case <-time.After(time.Second):
			t.Fatal("event batch was not admitted")
		}
	}
	receive(1)
	awaitEventDeadline(t, clock)
	// ACK is processed during SLOW's deadline, without waiting for the clock.
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 1, FlowControl: int32(data.FlowControl_FLOW_SLOW)}
	require.Eventually(t, func() bool { return !spool.Contains("sensor", producer.SessionID(), 1) }, time.Second, time.Millisecond)
	advanceEventPacingClock(t, clock, 99*time.Millisecond)
	require.Never(t, func() bool { return len(sent) > 0 }, 10*time.Millisecond, time.Millisecond)
	advanceEventPacingClock(t, clock, time.Millisecond)
	receive(2)

	clock.Advance(24 * time.Hour)
	enqueue(3)
	receive(3)
	enqueue(4)
	awaitEventDeadline(t, clock)
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW, FlowControl: int32(data.FlowControl_FLOW_PAUSE)}
	require.Eventually(t, func() bool { return client.flowControl.Load() == int32(data.FlowControl_FLOW_PAUSE) }, time.Second, time.Millisecond)
	clock.Advance(24 * time.Hour)
	require.Never(t, func() bool { return len(sent) > 0 }, 10*time.Millisecond, time.Millisecond)
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW, FlowControl: int32(data.FlowControl_FLOW_SLOW)}
	receive(4)
	enqueue(5)
	awaitEventDeadline(t, clock)
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW, FlowControl: int32(data.FlowControl_FLOW_CONTINUE)}
	receive(5)
	enqueue(6)
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW, FlowControl: int32(data.FlowControl_FLOW_SLOW)}
	// Cancellation releases either a pending pacing wait or the idle wait.
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
}

func TestEventCandidateAdmissionWaitsForPolicyCommit(t *testing.T) {
	client, spool := newTestClient(t)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	_, err := client.Enqueue(ingressBatch(1))
	require.NoError(t, err)
	stream := &fakeStream{controls: make(chan *eventsv1.EventIngressControl, 1)}
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- client.ServeNegotiated(ctx, stream, fakeStreamCancel(stream), nil, func() error {
			close(entered)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	<-entered
	require.Never(t, func() bool { return len(stream.messages()) > 1 }, 10*time.Millisecond, time.Millisecond)
	require.True(t, spool.Contains("hunter", "session", 1))
	offered, err := spool.OfferedThrough("hunter", "session")
	require.NoError(t, err)
	require.Zero(t, offered)
	close(release)
	require.Eventually(t, func() bool { return len(stream.messages()) == 2 }, time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
}
