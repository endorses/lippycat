package eventforwarding

import (
	"context"
	"sync/atomic"
	"testing"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/stretchr/testify/require"
)

func TestShutdownSendFencePreservesCustody(t *testing.T) {
	for _, denyOpen := range []bool{true, false} {
		t.Run(map[bool]string{true: "open", false: "batch"}[denyOpen], func(t *testing.T) {
			client, spool := newTestClient(t)
			_, err := client.Enqueue(ingressBatch(1))
			require.NoError(t, err)
			var allowed atomic.Bool
			allowed.Store(!denyOpen)
			client.config.SendAllowed = allowed.Load
			stream := &fakeStream{controls: make(chan *eventsv1.EventIngressControl, 1)}
			stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}
			stream.onSend = func(message *eventsv1.EventIngressMessage) {
				if message.GetOpen() != nil {
					allowed.Store(false)
				}
			}
			require.ErrorIs(t, client.Serve(context.Background(), stream, fakeStreamCancel(stream)), context.Canceled)
			require.Len(t, spool.Batches(), 1, "shutdown is not custody retirement")
			want := 0
			if !denyOpen {
				want = 1
			}
			require.Len(t, stream.messages(), want)
		})
	}
}

func TestShutdownSendFencePreservesIndependentLossCarrier(t *testing.T) {
	client, spool, originals := pausedLossFixture(t, 1)
	var allowed atomic.Bool
	allowed.Store(true)
	client.config.SendAllowed = allowed.Load
	stream := pausedReportStream()
	var reports atomic.Uint64
	err := client.ServeNegotiatedWithLossReporter(context.Background(), stream, fakeStreamCancel(stream), []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_NTP}, func() error { allowed.Store(false); return nil }, func(context.Context, *eventsv1.ProtocolEventBatch) error { reports.Add(1); return nil })
	require.ErrorIs(t, err, context.Canceled)
	require.Zero(t, reports.Load())
	require.Len(t, spool.Batches(), len(originals))
	require.Len(t, stream.messages(), 1)
}
