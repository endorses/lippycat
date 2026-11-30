//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventloss"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type eventBacklogStream struct {
	eventsv1.EventService_StreamEventsClient
	ctx      context.Context
	sent     chan *eventsv1.EventIngressMessage
	controls chan *eventsv1.EventIngressControl
}

func (s *eventBacklogStream) Send(message *eventsv1.EventIngressMessage) error {
	select {
	case s.sent <- message:
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

func (s *eventBacklogStream) Recv() (*eventsv1.EventIngressControl, error) {
	select {
	case control := <-s.controls:
		return control, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

type eventBacklogLossReporter struct {
	management.ManagementServiceClient
	reports chan *management.EventLossReportRequest
}

func (r eventBacklogLossReporter) ReportEventLosses(ctx context.Context, request *management.EventLossReportRequest, _ ...grpc.CallOption) (*management.EventLossReportReceipt, error) {
	select {
	case r.reports <- request:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return &management.EventLossReportReceipt{
		Version: request.Version, SourceNodeId: request.SourceNodeId, ProducerSessionId: request.ProducerSessionId,
		RegistrationGeneration: request.RegistrationGeneration, BatchSequence: request.BatchSequence,
		BatchSha256: request.BatchSha256, IngressProfile: request.IngressProfile, Durable: true,
	}, nil
}

func TestEventBacklogAdmissionSurvivesFailedAndDelayedSetup(t *testing.T) {
	const source, session = "edge", "capture-session"
	dns := eventsv1.EventKind_EVENT_KIND_DNS
	config := eventspool.Config{Directory: t.TempDir()}
	forwardConfig := eventforwarding.Config{
		SourceNodeID: source, ProducerSessionID: session, SemanticProfileRevision: 1, EventKinds: []eventsv1.EventKind{dns},
	}
	openBacklog := func() (*eventspool.Spool, *eventforwarding.Client) {
		t.Helper()
		spool, err := eventspool.Open(config)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, spool.Close()) })
		candidate, err := eventforwarding.New(forwardConfig, spool)
		require.NoError(t, err)
		return spool, candidate
	}
	spool, candidate := openBacklog()
	event := events.NewDNSEvent(events.Envelope{
		Timestamp: time.Unix(1, 0), EventID: events.DeliveryEventID(source, session, 1),
		NodeID: source, ProducerSessionID: session, EventSequence: 1, UID: "flow",
		Flow: events.FlowTuple{
			Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.2"),
			SourcePort: 53000, DestinationPort: 53,
		},
		CaptureScope: events.CaptureScopeFiltered, Provenance: events.SourceProvenance{CaptureSource: "test"},
	})
	payload, err := protoadapter.ToProtoBatch(source, session, 1, []events.Event{event}, nil, 1)
	require.NoError(t, err)
	// Match the spool's canonical empty stats representation.
	payload.Stats = &eventsv1.EventBatchStats{}
	loss := &eventsv1.ProtocolEventBatch{
		SourceNodeId: source, ProducerSessionId: session, BatchSequence: 2, SemanticProfileRevision: 1,
		Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{
			Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, SourceNodeId: source, ProducerSessionId: session, Count: 1,
			EventSequenceRanges: []*eventsv1.SequenceRange{{First: 2, Last: 2}},
		}}},
	}
	for _, batch := range []*eventsv1.ProtocolEventBatch{payload, loss} {
		result, err := candidate.Enqueue(batch)
		require.NoError(t, err)
		require.True(t, result.Stored)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reports := make(chan *management.EventLossReportRequest, 1)
	newAttempt := func(first *eventsv1.EventIngressControl, attachErr error) (*Manager, *eventBacklogStream, func()) {
		m := New(Config{HunterID: source}, nil, nil, nil, nil, nil)
		m.ctx = ctx
		m.connCtx, m.connCancel = context.WithCancel(ctx)
		m.generation.Store(1)
		m.registration = &management.RegistrationResponse{LossReportVersion: eventloss.Version, LossReportGeneration: make([]byte, eventloss.GenerationBytes)}
		m.candidateKinds = []eventsv1.EventKind{dns}
		m.mgmtClient = eventBacklogLossReporter{reports: reports}
		m.SetEventForwarder(candidate)
		stream := &eventBacklogStream{
			sent: make(chan *eventsv1.EventIngressMessage, 4), controls: make(chan *eventsv1.EventIngressControl, 1),
		}
		if first != nil {
			stream.controls <- first
		}
		m.eventClient = eventAccessService{open: func(ctx context.Context) (eventsv1.EventService_StreamEventsClient, error) {
			if attachErr != nil {
				return nil, attachErr
			}
			stream.ctx = ctx
			return stream, nil
		}}
		stop := func() {
			m.connCancel()
			m.sourceWg.Wait()
		}
		t.Cleanup(stop)
		return m, stream, stop
	}
	read := func(stream *eventBacklogStream) *eventsv1.EventIngressMessage {
		t.Helper()
		select {
		case message := <-stream.sent:
			return message
		case <-ctx.Done():
			t.Fatal("event stream did not send the expected message")
			return nil
		}
	}
	checkOpen := func(stream *eventBacklogStream) {
		t.Helper()
		open := read(stream).GetOpen()
		require.NotNil(t, open)
		require.Equal(t, source, open.SourceNodeId)
		require.Equal(t, session, open.ProducerSessionId)
	}
	checkUnoffered := func(stream *eventBacklogStream) {
		t.Helper()
		require.Empty(t, stream.sent)
		offered, err := spool.OfferedThrough(source, session)
		require.NoError(t, err)
		require.Zero(t, offered)
		retained := spool.Batches()
		require.Len(t, retained, 2)
		require.True(t, proto.Equal(payload, retained[0]))
		require.True(t, proto.Equal(loss, retained[1]))
	}

	attachErr := errors.New("event stream attachment failed")
	m, stream, stop := newAttempt(nil, attachErr)
	require.ErrorIs(t, m.startEventStreaming(), attachErr)
	require.Nil(t, m.eventSetupCommit)
	stop()
	checkUnoffered(stream)

	m, stream, stop = newAttempt(&eventsv1.EventIngressControl{Error: "ingress denied"}, nil)
	require.ErrorContains(t, m.startEventStreaming(), "malformed control or processor error")
	require.Nil(t, m.eventSetupCommit)
	stop()
	checkOpen(stream)
	checkUnoffered(stream)

	accept := func(flow data.FlowControl) *eventsv1.EventIngressControl {
		return &eventsv1.EventIngressControl{
			Kind:            eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED,
			AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE, FlowControl: int32(flow),
		}
	}
	m, stream, stop = newAttempt(accept(data.FlowControl_FLOW_CONTINUE), nil)
	require.NoError(t, m.startEventStreaming())
	require.NotNil(t, m.eventSetupCommit)
	checkOpen(stream)
	checkUnoffered(stream)
	// An accepted candidate with pending policy must join without sending even
	// if the peer would immediately allow data.
	stop()
	checkUnoffered(stream)
	require.Empty(t, reports)
	// Recover the durable records after the refused and canceled attempts.
	// Both the original batch bytes and offer frontier must survive reopening.
	require.NoError(t, spool.Close())
	spool, candidate = openBacklog()
	checkUnoffered(stream)

	m, stream, _ = newAttempt(accept(data.FlowControl_FLOW_PAUSE), nil)
	require.NoError(t, m.startEventStreaming())
	checkOpen(stream)
	checkUnoffered(stream)
	require.NoError(t, m.eventSetupCommit())
	// The independent loss path runs while PAUSE holds both ordinary stream
	// products. Observing that report synchronizes with the initial PAUSE.
	select {
	case report := <-reports:
		carrier, err := eventloss.Decode(report.EncodedBatch, report.BatchSha256)
		require.NoError(t, err)
		require.True(t, proto.Equal(loss, carrier))
	case <-ctx.Done():
		t.Fatal("initial PAUSE did not allow independent loss reporting")
	}
	checkUnoffered(stream)

	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_FLOW, FlowControl: int32(data.FlowControl_FLOW_RESUME)}
	require.True(t, proto.Equal(payload, read(stream).GetBatch()))
	require.True(t, proto.Equal(loss, read(stream).GetBatch()))
	require.True(t, spool.HasPending(), "a wire send alone cannot retire retained work")
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 2}
	require.Eventually(t, func() bool { return !spool.HasPending() }, time.Second, time.Millisecond)
	require.Empty(t, stream.sent)
}
