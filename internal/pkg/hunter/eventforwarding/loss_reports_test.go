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
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func pausedLossFixture(t *testing.T, count int) (*Client, *eventspool.Spool, []*eventsv1.ProtocolEventBatch) {
	t.Helper()
	producer, err := events.NewLiveProducer("sensor")
	require.NoError(t, err)
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	client, err := New(Config{SourceNodeID: "sensor", ProducerSessionID: producer.SessionID(), Profile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE}, spool)
	require.NoError(t, err)
	for n := 1; n <= count; n++ {
		b, err := protoadapter.ToProtoBatch("sensor", producer.SessionID(), uint64(n), []events.Event{negotiatedNTP(producer)}, nil, 1)
		require.NoError(t, err)
		_, err = client.Enqueue(b)
		require.NoError(t, err)
	}
	last := uint64(count + 1)
	carrier := &eventsv1.ProtocolEventBatch{SourceNodeId: "sensor", ProducerSessionId: producer.SessionID(), BatchSequence: last, SemanticProfileRevision: 1,
		Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: "sensor", ProducerSessionId: producer.SessionID(), EventSequenceRanges: []*eventsv1.SequenceRange{{First: last, Last: last}}}}}}
	_, err = client.Enqueue(carrier)
	require.NoError(t, err)
	return client, spool, spool.Batches()
}

func pausedReportStream() *fakeStream {
	stream := &fakeStream{controls: make(chan *eventsv1.EventIngressControl, 8)}
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE, FlowControl: int32(data.FlowControl_FLOW_PAUSE)}
	return stream
}

func TestIndependentLossReportPassesUnsentPayloadWithoutCustodyAdvance(t *testing.T) {
	client, spool, originals := pausedLossFixture(t, batchFetchLimit+2)
	stream := pausedReportStream()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reported := make(chan *eventsv1.ProtocolEventBatch, 1)
	done := make(chan error, 1)
	go func() {
		done <- client.ServeNegotiatedWithLossReporter(ctx, stream, fakeStreamCancel(stream), []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_NTP}, func() error { return nil }, func(_ context.Context, batch *eventsv1.ProtocolEventBatch) error {
			reported <- batch
			return nil
		})
	}()
	select {
	case batch := <-reported:
		require.True(t, proto.Equal(originals[len(originals)-1], batch))
	case <-time.After(time.Second):
		t.Fatal("loss carrier remained blocked behind unsent payload")
	}
	require.Len(t, stream.messages(), 1, "PAUSE must prevent every ordinary stream batch")
	offered, err := spool.OfferedThrough(client.config.SourceNodeID, client.ProducerSessionID())
	require.NoError(t, err)
	require.Zero(t, offered)
	lossOffered, err := spool.LossOfferedThrough(client.config.SourceNodeID, client.ProducerSessionID())
	require.NoError(t, err)
	require.Equal(t, originals[len(originals)-1].BatchSequence, lossOffered)
	require.Len(t, spool.Batches(), len(originals))
	// Even a hostile peer cannot use this independent receipt to cumulatively
	// retire the unsent prefix. The stream attempt ends with all custody intact.
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: lossOffered, FlowControl: int32(data.FlowControl_FLOW_PAUSE)}
	require.ErrorContains(t, <-done, "offered history")
	require.Len(t, spool.Batches(), len(originals))
}

func TestIndependentLossRPCDoesNotBlockResumeAndCancellationJoinsWorker(t *testing.T) {
	client, spool, originals := pausedLossFixture(t, 1)
	stream := pausedReportStream()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered, exited := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- client.ServeNegotiatedWithLossReporter(ctx, stream, fakeStreamCancel(stream), []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_NTP}, func() error { return nil }, func(ctx context.Context, _ *eventsv1.ProtocolEventBatch) error {
			close(entered)
			defer close(exited)
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	<-entered
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW, FlowControl: int32(data.FlowControl_FLOW_RESUME)}
	require.Eventually(t, func() bool { return len(stream.messages()) == 3 }, time.Second, time.Millisecond)
	messages := stream.messages()
	for index, original := range originals {
		require.True(t, proto.Equal(original, messages[index+1].GetBatch()), "RESUME must replay original bytes and identities in order")
	}
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 2}
	require.Eventually(t, func() bool { return len(spool.Batches()) == 0 }, time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
	select {
	case <-exited:
	default:
		t.Fatal("Serve returned before its independent reporting worker joined")
	}
}

func TestIndependentLossReoffersSameCarrierOnReplacementStream(t *testing.T) {
	client, spool, originals := pausedLossFixture(t, 1)
	for range 2 {
		stream := pausedReportStream()
		ctx, cancel := context.WithCancel(context.Background())
		reported := make(chan *eventsv1.ProtocolEventBatch, 1)
		done := make(chan error, 1)
		go func() {
			done <- client.ServeNegotiatedWithLossReporter(ctx, stream, fakeStreamCancel(stream), []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_NTP}, func() error { return nil }, func(_ context.Context, batch *eventsv1.ProtocolEventBatch) error {
				reported <- batch
				return nil
			})
		}()
		require.True(t, proto.Equal(originals[1], <-reported))
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
		require.Len(t, spool.Batches(), 2)
	}
}
