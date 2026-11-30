package eventforwarding

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestEventTransportSchemaHasNoRawPacketBytes(t *testing.T) {
	visited := make(map[protoreflect.FullName]bool)
	var checkMessage func(protoreflect.MessageDescriptor)
	checkMessage = func(message protoreflect.MessageDescriptor) {
		if visited[message.FullName()] {
			return
		}
		visited[message.FullName()] = true
		fields := message.Fields()
		for i := 0; i < fields.Len(); i++ {
			field := fields.Get(i)
			// Bounded identifiers and fixed header values are typed metadata, not
			// raw packet bodies. The adapter validates these exact field bounds.
			boundedMetadata := map[protoreflect.FullName]bool{
				"lippycat.events.v1.DHCPEvent.hardware_address":       true,
				"lippycat.events.v1.DHCPEvent.client_identifier":      true,
				"lippycat.events.v1.DHCPEvent.parameter_request_list": true,
				"lippycat.events.v1.NTPEvent.reference_id":            true,
			}
			if !boundedMetadata[field.FullName()] {
				require.NotEqualf(t, protoreflect.BytesKind, field.Kind(),
					"event transport field %s must not carry raw packet bytes", field.FullName())
			}
			if field.Kind() == protoreflect.MessageKind {
				checkMessage(field.Message())
			}
		}
	}

	checkMessage((&eventsv1.ProtocolEventBatch{}).ProtoReflect().Descriptor())
}

func TestSinkReportsUnsupportedContentAndCarriesExactGap(t *testing.T) {
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir()})
	require.NoError(t, err)
	producer, err := events.NewLiveProducer("hunter-a")
	require.NoError(t, err)
	var unsupported uint64
	client, err := New(Config{SourceNodeID: "hunter-a", ProducerSessionID: producer.SessionID(), EventKinds: []eventsv1.EventKind{eventsv1.EventKind_EVENT_KIND_DNS}, OnLoss: func(kind eventsv1.LossKind, count uint64) {
		if kind == eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT {
			unsupported += count
		}
	}}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, 1, 1)
	require.NoError(t, err)

	content := producer.Assign(events.NewFileContentEvent(events.Envelope{Timestamp: time.Unix(1, 0), NodeID: "hunter-a"}))
	require.NoError(t, sink.HandleEvent(context.Background(), content))
	require.Equal(t, uint64(1), unsupported)
	require.Empty(t, spool.Batches())

	envelope := events.Envelope{Timestamp: time.Unix(2, 0), NodeID: "hunter-a", CaptureScope: events.CaptureScopeFiltered, Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53}}
	dns := producer.Assign(events.NewDNSEvent(envelope))
	require.NoError(t, sink.HandleEvent(context.Background(), dns))
	batches := spool.Batches()
	require.Len(t, batches, 1)
	losses := batches[0].GetStats().GetLosses()
	require.Len(t, losses, 1)
	require.Equal(t, eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT, losses[0].GetKind())
	require.Equal(t, uint64(1), losses[0].GetEventSequenceRanges()[0].GetFirst())
	require.Equal(t, uint64(1), losses[0].GetEventSequenceRanges()[0].GetLast())
}

func TestSinkRetainsTransportInvalidEventAndContinues(t *testing.T) {
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	producer, err := events.NewLiveProducer("hunter-a")
	require.NoError(t, err)
	var notices []lossNotification
	client, err := New(Config{
		SourceNodeID: "hunter-a", ProducerSessionID: producer.SessionID(),
		OnLoss: func(kind eventsv1.LossKind, count uint64) {
			notices = append(notices, lossNotification{kind: kind, count: count})
		},
	}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, 1, 1)
	require.NoError(t, err)
	envelope := events.Envelope{
		Timestamp: time.Unix(1, 0), NodeID: "hunter-a", CaptureScope: events.CaptureScopeFiltered,
		Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53},
	}
	invalid := events.NewDNSEvent(envelope)
	invalid.Answers = make([]string, 4097)
	require.NoError(t, sink.HandleEvent(context.Background(), producer.Assign(invalid)))
	require.Equal(t, []lossNotification{{kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, count: 1}}, notices)
	require.True(t, spool.HasPendingLosses())

	valid := events.NewDNSEvent(envelope)
	valid.Query = "example.test"
	require.NoError(t, sink.HandleEvent(context.Background(), producer.Assign(valid)))
	batches := spool.Batches()
	require.Len(t, batches, 1)
	require.Equal(t, uint64(2), batches[0].GetEvents()[0].GetEventSequence())
	require.Len(t, batches[0].GetStats().GetLosses(), 1)
	require.Equal(t, eventsv1.LossKind_LOSS_KIND_TRANSPORT, batches[0].GetStats().GetLosses()[0].GetKind())
	require.Equal(t, uint64(1), batches[0].GetStats().GetLosses()[0].GetEventSequenceRanges()[0].GetFirst())
	require.False(t, spool.HasPendingLosses())
}

func TestSinkFlushPersistsTerminalUnsupportedLoss(t *testing.T) {
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir()})
	require.NoError(t, err)
	producer, err := events.NewLiveProducer("hunter-a")
	require.NoError(t, err)
	client, err := New(Config{SourceNodeID: "hunter-a", ProducerSessionID: producer.SessionID()}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, 1, 1)
	require.NoError(t, err)
	require.NoError(t, sink.HandleEvent(context.Background(), producer.Assign(events.NewFileContentEvent(events.Envelope{Timestamp: time.Unix(1, 0), NodeID: "hunter-a"}))))
	require.NoError(t, sink.Flush(context.Background()))
	batches := spool.Batches()
	require.Len(t, batches, 1)
	require.Empty(t, batches[0].GetEvents())
	require.Equal(t, uint64(1), batches[0].GetStats().GetLosses()[0].GetEventSequenceRanges()[0].GetLast())
}

func TestSinkUnsupportedLossSurvivesRestartBeforeFlush(t *testing.T) {
	dir := t.TempDir()
	producer, err := events.NewLiveProducer("hunter-a")
	require.NoError(t, err)
	spool, err := eventspool.Open(eventspool.Config{Directory: dir})
	require.NoError(t, err)
	client, err := New(Config{SourceNodeID: "hunter-a", ProducerSessionID: producer.SessionID()}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, 1, 1)
	require.NoError(t, err)
	unsupported := producer.Assign(events.NewFileContentEvent(events.Envelope{Timestamp: time.Unix(1, 0), NodeID: "hunter-a"}))
	require.NoError(t, sink.HandleEvent(context.Background(), unsupported))
	require.True(t, spool.HasPendingLosses())
	require.NoError(t, spool.Close())

	recovered, err := eventspool.Open(eventspool.Config{Directory: dir})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, recovered.Close()) })
	recoveredClient, err := New(Config{SourceNodeID: "hunter-a", ProducerSessionID: producer.SessionID()}, recovered)
	require.NoError(t, err)
	recoveredSink, err := NewSink(recoveredClient, 1, 1)
	require.NoError(t, err)
	require.NoError(t, recoveredSink.Flush(context.Background()))
	batches, err := recovered.BatchesAfter("hunter-a", producer.SessionID(), 0, 2)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.Empty(t, batches[0].GetEvents())
	require.Equal(t, eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT, batches[0].GetStats().GetLosses()[0].GetKind())
	require.Equal(t, uint64(1), batches[0].GetStats().GetLosses()[0].GetEventSequenceRanges()[0].GetFirst())
}

func TestSinkOversizedEventRetainsLossAndReusesSequenceForValidEvent(t *testing.T) {
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir(), MaxRecordBytes: 1024})
	require.NoError(t, err)
	producer, err := events.NewLiveProducer("hunter-a")
	require.NoError(t, err)
	var transportLoss uint64
	client, err := New(Config{
		SourceNodeID: "hunter-a", ProducerSessionID: producer.SessionID(),
		OnLoss: func(kind eventsv1.LossKind, count uint64) {
			if kind == eventsv1.LossKind_LOSS_KIND_TRANSPORT {
				transportLoss += count
			}
		},
	}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, 1, 1)
	require.NoError(t, err)

	envelope := events.Envelope{
		Timestamp: time.Unix(1, 0), NodeID: "hunter-a", CaptureScope: events.CaptureScopeFiltered,
		Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53},
	}
	oversized := events.NewDNSEvent(envelope)
	oversized.Query = strings.Repeat("x", 2048)
	require.NoError(t, sink.HandleEvent(context.Background(), producer.Assign(oversized)))
	require.Equal(t, uint64(1), transportLoss)
	require.Equal(t, uint64(1), sink.nextBatchSequence)

	valid := events.NewDNSEvent(envelope)
	valid.Query = "example.test"
	require.NoError(t, sink.HandleEvent(context.Background(), producer.Assign(valid)))
	require.Equal(t, uint64(2), sink.nextBatchSequence)
	batches, err := spool.BatchesAfter("hunter-a", producer.SessionID(), 0, 2)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.Equal(t, uint64(1), batches[0].GetBatchSequence())
	require.Len(t, batches[0].GetEvents(), 1)
	require.Equal(t, uint64(2), batches[0].GetEvents()[0].GetEventSequence())
	require.Len(t, batches[0].GetStats().GetLosses(), 1)
	require.Equal(t, uint64(1), batches[0].GetStats().GetLosses()[0].GetCount())
	require.Equal(t, uint64(1), batches[0].GetStats().GetLosses()[0].GetEventSequenceRanges()[0].GetFirst())
}

func TestSinkFlushesFragmentedDurableLossesBeforeValidEvent(t *testing.T) {
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	producer, err := events.NewLiveProducer("hunter-a")
	require.NoError(t, err)
	client, err := New(Config{SourceNodeID: "hunter-a", ProducerSessionID: producer.SessionID()}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, 1, 1)
	require.NoError(t, err)

	losses := make([]*eventsv1.EventLoss, 0, 4097)
	for i := uint64(0); i < 4097; i++ {
		sequence := uint64(10_000) + i*2
		losses = append(losses, &eventsv1.EventLoss{
			Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1,
			SourceNodeId: "hunter-a", ProducerSessionId: producer.SessionID(),
			EventSequenceRanges: []*eventsv1.SequenceRange{{First: sequence, Last: sequence}},
		})
	}
	retained, err := client.retainLosses(losses)
	require.NoError(t, err)
	require.True(t, retained.Committed)

	envelope := events.Envelope{
		Timestamp: time.Unix(1, 0), NodeID: "hunter-a", CaptureScope: events.CaptureScopeFiltered,
		Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53},
	}
	require.NoError(t, sink.HandleEvent(context.Background(), producer.Assign(events.NewDNSEvent(envelope))))

	batches, err := spool.BatchesAfter("hunter-a", producer.SessionID(), 0, 3)
	require.NoError(t, err)
	require.Len(t, batches, 2)
	require.Empty(t, batches[0].GetEvents())
	require.Len(t, batches[0].GetStats().GetLosses()[0].GetEventSequenceRanges(), 4096)
	require.Len(t, batches[1].GetEvents(), 1)
	require.Equal(t, uint64(1), batches[1].GetEvents()[0].GetEventSequence())
	require.Equal(t, uint64(2), batches[1].GetBatchSequence())
	require.Len(t, batches[1].GetStats().GetLosses()[0].GetEventSequenceRanges(), 1)
	require.False(t, spool.HasPendingLosses())
}

func TestSinkDoesNotRecountInheritedLossesOnRepeatedEviction(t *testing.T) {
	now := time.Unix(1, 0)
	spool, err := eventspool.Open(eventspool.Config{
		Directory: t.TempDir(), Policy: eventspool.DropOldest, MaxAge: time.Second,
		Clock: func() time.Time { return now },
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	producer, err := events.NewLiveProducer("hunter-a")
	require.NoError(t, err)
	var transportLoss uint64
	client, err := New(Config{
		SourceNodeID: "hunter-a", ProducerSessionID: producer.SessionID(),
		OnLoss: func(kind eventsv1.LossKind, count uint64) {
			if kind == eventsv1.LossKind_LOSS_KIND_TRANSPORT {
				transportLoss += count
			}
		},
	}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, 1, 1)
	require.NoError(t, err)
	envelope := events.Envelope{
		Timestamp: time.Unix(1, 0), NodeID: "hunter-a", CaptureScope: events.CaptureScopeFiltered,
		Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53},
	}

	require.NoError(t, sink.HandleEvent(context.Background(), producer.Assign(events.NewDNSEvent(envelope))))
	now = now.Add(2 * time.Second)
	require.NoError(t, sink.HandleEvent(context.Background(), producer.Assign(events.NewDNSEvent(envelope))))
	require.Equal(t, uint64(1), transportLoss)
	now = now.Add(2 * time.Second)
	require.NoError(t, sink.HandleEvent(context.Background(), producer.Assign(events.NewDNSEvent(envelope))))
	require.Equal(t, uint64(2), transportLoss, "the inherited first loss must not be counted again")

	wireLosses := spool.Batches()[0].GetStats().GetLosses()
	require.Len(t, wireLosses, 1)
	require.Equal(t, uint64(2), wireLosses[0].GetCount())
}

func TestSinkFlushesRecoveredOversizedLossAsLossOnlyBatch(t *testing.T) {
	dir := t.TempDir()
	producer, err := events.NewLiveProducer("hunter-a")
	require.NoError(t, err)
	spool, err := eventspool.Open(eventspool.Config{Directory: dir, MaxRecordBytes: 1024})
	require.NoError(t, err)
	client, err := New(Config{SourceNodeID: "hunter-a", ProducerSessionID: producer.SessionID()}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, 1, 1)
	require.NoError(t, err)
	envelope := events.Envelope{
		Timestamp: time.Unix(1, 0), NodeID: "hunter-a", CaptureScope: events.CaptureScopeFiltered,
		Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53},
	}
	oversized := events.NewDNSEvent(envelope)
	oversized.Query = strings.Repeat("x", 2048)
	require.NoError(t, sink.HandleEvent(context.Background(), producer.Assign(oversized)))
	require.True(t, spool.HasPendingLosses())
	require.NoError(t, spool.Close())

	recovered, err := eventspool.Open(eventspool.Config{Directory: dir, MaxRecordBytes: 1024})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, recovered.Close()) })
	recoveredClient, err := New(Config{SourceNodeID: "hunter-a", ProducerSessionID: producer.SessionID()}, recovered)
	require.NoError(t, err)
	recoveredSink, err := NewSink(recoveredClient, 1, 1)
	require.NoError(t, err)
	require.NoError(t, recoveredSink.Flush(context.Background()))

	batches, err := recovered.BatchesAfter("hunter-a", producer.SessionID(), 0, 2)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	require.Empty(t, batches[0].GetEvents())
	require.Equal(t, uint64(1), batches[0].GetBatchSequence())
	require.Equal(t, uint64(1), batches[0].GetStats().GetLosses()[0].GetCount())
	require.False(t, recovered.HasPendingLosses())
}

func TestSinkCommittedRejectionClearsVolatileLossAndStopsOnUncertainty(t *testing.T) {
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	client, err := New(Config{SourceNodeID: "hunter-a", ProducerSessionID: "session-a"}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, 7, 1)
	require.NoError(t, err)
	sink.pendingLosses = []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1}}

	err = sink.applyEnqueueResult(eventspool.EnqueueResult{Rejection: eventspool.RejectionRecordTooLarge}, eventspool.ErrDurabilityUncertain)
	require.ErrorIs(t, err, eventspool.ErrDurabilityUncertain)
	require.Empty(t, sink.pendingLosses, "durably adopted coverage must not be retried by the sink")
	require.Equal(t, uint64(7), sink.nextBatchSequence, "a rejection does not consume a batch sequence")
}

func TestSinkStopsAfterFinalBatchSequenceWithoutWrapping(t *testing.T) {
	const session = "30313233343536373839616263646566"
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	producer, err := events.ResumeLiveProducer("hunter-a", session, ^uint64(0)-1)
	require.NoError(t, err)
	client, err := New(Config{SourceNodeID: "hunter-a", ProducerSessionID: session}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, ^uint64(0), 1)
	require.NoError(t, err)

	event := producer.Assign(events.NewDNSEvent(events.Envelope{
		Timestamp: time.Unix(1, 0), NodeID: "hunter-a", CaptureScope: events.CaptureScopeFiltered,
		Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53},
	}))
	require.NoError(t, sink.HandleEvent(context.Background(), event))
	require.Equal(t, ^uint64(0), sink.nextBatchSequence)
	require.ErrorIs(t, sink.failed, errBatchSequenceExhausted)
	require.ErrorIs(t, sink.Flush(context.Background()), errBatchSequenceExhausted)
	batches := spool.Batches()
	require.Len(t, batches, 1)
	require.Equal(t, ^uint64(0), batches[0].GetBatchSequence())
}

func TestSinkFlushFailsStopWhenLossCarrierReplacementCannotProgress(t *testing.T) {
	dir := t.TempDir()
	spool, err := eventspool.Open(eventspool.Config{Directory: dir, Policy: eventspool.DropOldest})
	require.NoError(t, err)
	first := &eventsv1.EventLoss{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: "node", ProducerSessionId: "session", EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 1}}}
	_, err = spool.RetainLosses([]*eventsv1.EventLoss{first})
	require.NoError(t, err)
	_, err = spool.FlushPendingLosses("node", "session", 1, 1)
	require.NoError(t, err)
	limit := spool.Bytes()
	require.NoError(t, spool.Close())

	spool, err = eventspool.Open(eventspool.Config{Directory: dir, Policy: eventspool.DropOldest, MaxBytes: limit})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	second := &eventsv1.EventLoss{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: "node", ProducerSessionId: "session", EventSequenceRanges: []*eventsv1.SequenceRange{{First: 3, Last: 3}}}
	_, err = spool.RetainLosses([]*eventsv1.EventLoss{second})
	require.NoError(t, err)
	client, err := New(Config{SourceNodeID: "node", ProducerSessionID: "session"}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, 2, 1)
	require.NoError(t, err)
	err = sink.Flush(context.Background())
	require.ErrorContains(t, err, "made no progress")
	require.True(t, spool.Contains("node", "session", 1))
	require.True(t, spool.HasPendingLosses())
}

func TestDispatcherStopsForwardingAfterFatalSpoolErrorAndRetainsQueuedRanges(t *testing.T) {
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir()})
	require.NoError(t, err)
	producer, err := events.NewLiveProducer("hunter-a")
	require.NoError(t, err)
	client, err := New(Config{SourceNodeID: "hunter-a", ProducerSessionID: producer.SessionID()}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, 1, 1)
	require.NoError(t, err)
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 8, SinkQueueSize: 8})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Register(sink))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	require.NoError(t, dispatcher.Start(ctx))
	require.NoError(t, spool.Close())

	envelope := events.Envelope{
		Timestamp: time.Unix(1, 0), NodeID: "hunter-a", CaptureScope: events.CaptureScopeFiltered,
		Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53},
	}
	first := producer.Assign(events.NewDNSEvent(envelope))
	second := producer.Assign(events.NewDNSEvent(envelope))
	third := producer.Assign(events.NewDNSEvent(envelope))
	// Admit both events together so the first terminal failure cannot race
	// with admission of the queued event whose loss coverage we verify.
	require.True(t, dispatcher.EnqueueBatch([]events.Event{first, second}))
	require.Eventually(t, func() bool { return dispatcher.Stats().SinkErrors == 1 }, time.Second, time.Millisecond)
	require.False(t, dispatcher.Enqueue(third), "terminal forwarding failure must stop new dispatcher admission")
	require.ErrorIs(t, dispatcher.Stop(context.Background()), eventspool.ErrClosed)
	require.EqualValues(t, 1, dispatcher.Stats().Dropped)
	require.Zero(t, dispatcher.Stats().SinkDropped)

	sink.mu.Lock()
	defer sink.mu.Unlock()
	require.ErrorIs(t, sink.failed, eventspool.ErrClosed)
	require.Len(t, sink.pendingLosses, 2)
	for i, want := range []struct {
		kind        eventsv1.LossKind
		first, last uint64
	}{
		{eventsv1.LossKind_LOSS_KIND_DISPATCH, 3, 3},
		{eventsv1.LossKind_LOSS_KIND_TRANSPORT, 1, 2},
	} {
		loss := sink.pendingLosses[i]
		require.Equal(t, want.kind, loss.GetKind())
		require.Equal(t, "hunter-a", loss.GetSourceNodeId())
		require.Equal(t, producer.SessionID(), loss.GetProducerSessionId())
		require.Equal(t, want.last-want.first+1, loss.GetCount())
		rangeSet := loss.GetEventSequenceRanges()
		require.Len(t, rangeSet, 1)
		require.Equal(t, want.first, rangeSet[0].GetFirst())
		require.Equal(t, want.last, rangeSet[0].GetLast())
	}
}
