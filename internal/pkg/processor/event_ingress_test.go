//go:build processor || tap || all

package processor

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/broadcast"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func ingressBatch(t *testing.T, batch, sequence uint64) *eventsv1.ProtocolEventBatch {
	t.Helper()
	producer, err := events.NewOfflineProducer("node-a", events.OfflineSession{InputIdentity: "fixture", AnalysisProfile: "profile-1", SourceOrdering: []string{"fixture"}})
	require.NoError(t, err)
	envelope := events.Envelope{Timestamp: time.Unix(1, 0), NodeID: "node-a", CaptureScope: events.CaptureScopeFull, Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53}}
	ev := producer.Assign(events.NewDNSEvent(envelope))
	// Advance the deterministic producer when a later event sequence is needed.
	for ev.Envelope().EventSequence < sequence {
		ev = producer.Assign(events.NewDNSEvent(envelope))
	}
	wire, err := protoadapter.ToProtoBatch("node-a", ev.Envelope().ProducerSessionID, batch, []events.Event{ev}, nil, 1)
	require.NoError(t, err)
	return wire
}

func ingressBatchWithEventCount(t *testing.T, batch uint64, count int) *eventsv1.ProtocolEventBatch {
	t.Helper()
	producer, err := events.NewOfflineProducer("node-a", events.OfflineSession{InputIdentity: "fixture", AnalysisProfile: "profile-1", SourceOrdering: []string{"fixture"}})
	require.NoError(t, err)
	envelope := events.Envelope{Timestamp: time.Unix(1, 0), NodeID: "node-a", CaptureScope: events.CaptureScopeFull, Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53}}
	batchEvents := make([]events.Event, 0, count)
	for range count {
		batchEvents = append(batchEvents, producer.Assign(events.NewDNSEvent(envelope)))
	}
	wire, err := protoadapter.ToProtoBatch("node-a", producer.SessionID(), batch, batchEvents, nil, 1)
	require.NoError(t, err)
	return wire
}

func TestEventIngressRejectsLimitBelowDurableSenderContract(t *testing.T) {
	_, err := newEventIngress(EventIngressPolicy{Profile: "memory_only", MaxBatchBytes: protoadapter.MaxEncodedBatchBytes - 1})
	require.ErrorContains(t, err, "below the durable forwarding contract")
}

func TestNegotiateEventForwardingRejectsAndExplicitlyFallsBack(t *testing.T) {
	bad := &management.EventForwardingCapabilities{RequestedMode: management.ForwardingMode_FORWARDING_MODE_EVENTS, EventApiMajors: []uint32{2}, SemanticProfileRevision: 1, EventKinds: []int32{1}, StatefulAnalysisFeatures: []string{"tcp_reassembly", "connection_tracking", "file_metadata"}}
	_, _, _, _, _, err := negotiateEventForwarding(bad)
	require.Error(t, err)
	bad.AllowPacketFallback = true
	mode, _, _, _, notice, err := negotiateEventForwarding(bad)
	require.NoError(t, err)
	assert.Equal(t, management.ForwardingMode_FORWARDING_MODE_PACKETS, mode)
	assert.Contains(t, notice, "explicit packet fallback")
}

func TestNegotiateEventForwardingRejectsInsufficientStatefulAnalysis(t *testing.T) {
	capabilities := &management.EventForwardingCapabilities{RequestedMode: management.ForwardingMode_FORWARDING_MODE_EVENTS, EventApiMajors: []uint32{1}, SemanticProfileRevision: 1, EventKinds: []int32{1}, StatefulAnalysisFeatures: []string{"tcp_reassembly"}}
	_, _, _, _, _, err := negotiateEventForwarding(capabilities)
	require.ErrorContains(t, err, "stateful features")
	capabilities.StatefulAnalysisFeatures = []string{"relay"}
	mode, _, _, _, _, err := negotiateEventForwarding(capabilities)
	require.NoError(t, err)
	require.Equal(t, management.ForwardingMode_FORWARDING_MODE_EVENTS, mode)
}

func TestRegisterHunterAcceptsMixedPacketAndEventModes(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "processor-a", ListenAddr: "127.0.0.1:0", MaxHunters: 2})
	require.NoError(t, err)

	packetResponse, err := p.RegisterHunter(context.Background(), &management.HunterRegistration{
		HunterId: "packet-hunter",
		EventForwarding: &management.EventForwardingCapabilities{
			RequestedMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
		},
	})
	require.NoError(t, err)
	require.True(t, packetResponse.GetAccepted())
	require.Equal(t, management.ForwardingMode_FORWARDING_MODE_PACKETS, packetResponse.GetAcceptedForwardingMode())

	eventResponse, err := p.RegisterHunter(context.Background(), &management.HunterRegistration{
		HunterId: "event-hunter",
		EventForwarding: &management.EventForwardingCapabilities{
			RequestedMode:            management.ForwardingMode_FORWARDING_MODE_EVENTS,
			EventApiMajors:           []uint32{1},
			EventKinds:               []int32{1, 2, 3, 4, 5, 6, 7},
			SemanticProfileRevision:  1,
			StatefulAnalysisFeatures: []string{"tcp_reassembly", "connection_tracking", "file_metadata"},
		},
	})
	require.NoError(t, err)
	require.True(t, eventResponse.GetAccepted())
	require.Equal(t, management.ForwardingMode_FORWARDING_MODE_EVENTS, eventResponse.GetAcceptedForwardingMode())

	require.Len(t, p.hunterManager.GetAll(""), 2)
}

func TestRegisterLegacyHunterDefaultsToPacketForwarding(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "processor-a", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)

	response, err := p.RegisterHunter(context.Background(), &management.HunterRegistration{
		HunterId: "legacy-hunter",
		Hostname: "legacy.example",
	})
	require.NoError(t, err)
	require.True(t, response.GetAccepted())
	require.Equal(t, management.ForwardingMode_FORWARDING_MODE_PACKETS, response.GetAcceptedForwardingMode())
	require.Zero(t, response.GetAcceptedEventApiMajor())
	require.Empty(t, response.GetAcceptedEventKinds())
	require.Zero(t, response.GetAcceptedSemanticProfileRevision())

	hunters := p.hunterManager.GetAll("")
	require.Len(t, hunters, 1)
	require.Equal(t, "legacy-hunter", hunters[0].ID)
}

func eventForwardingCapabilities(kinds ...int32) *management.EventForwardingCapabilities {
	return &management.EventForwardingCapabilities{
		RequestedMode:            management.ForwardingMode_FORWARDING_MODE_EVENTS,
		EventApiMajors:           []uint32{1},
		EventKinds:               kinds,
		SemanticProfileRevision:  1,
		StatefulAnalysisFeatures: []string{"tcp_reassembly", "connection_tracking", "file_metadata"},
	}
}

func eventIngressOpen(nodeID string, kinds ...eventsv1.EventKind) *eventsv1.EventIngressOpen {
	return &eventsv1.EventIngressOpen{
		SourceNodeId:            nodeID,
		ProducerSessionId:       "session-a",
		EventApiMajor:           1,
		SemanticProfileRevision: 1,
		EventKinds:              kinds,
	}
}

func TestOversizedForwardedEventThenValidEventIsAdmittedAndACKed(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 4, SinkQueueSize: 4})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Start(ctx))
	t.Cleanup(func() { require.NoError(t, dispatcher.Close(context.Background())) })
	ingress, err := newEventIngress(EventIngressPolicy{Dispatcher: dispatcher, Profile: "memory_only"})
	require.NoError(t, err)

	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir(), MaxRecordBytes: 1024})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	producer, err := events.NewLiveProducer("hunter-a")
	require.NoError(t, err)
	client, err := eventforwarding.New(eventforwarding.Config{SourceNodeID: "hunter-a", ProducerSessionID: producer.SessionID()}, spool)
	require.NoError(t, err)
	sink, err := eventforwarding.NewSink(client, 1, 1)
	require.NoError(t, err)
	envelope := events.Envelope{
		Timestamp: time.Unix(1, 0), NodeID: "hunter-a", CaptureScope: events.CaptureScopeFiltered,
		Flow: events.FlowTuple{Protocol: 17, SourceAddress: netip.MustParseAddr("192.0.2.1"), DestinationAddress: netip.MustParseAddr("192.0.2.53"), SourcePort: 53000, DestinationPort: 53},
	}
	oversized := events.NewDNSEvent(envelope)
	oversized.Query = strings.Repeat("x", 2048)
	require.NoError(t, sink.HandleEvent(ctx, producer.Assign(oversized)))
	valid := events.NewDNSEvent(envelope)
	valid.Query = "example.test"
	require.NoError(t, sink.HandleEvent(ctx, producer.Assign(valid)))

	batches, err := spool.BatchesAfter("hunter-a", producer.SessionID(), 0, 2)
	require.NoError(t, err)
	require.Len(t, batches, 1)
	open := &eventsv1.EventIngressOpen{SourceNodeId: "hunter-a", ProducerSessionId: producer.SessionID(), SemanticProfileRevision: 1}
	key := ingressKey(open.GetSourceNodeId(), open.GetProducerSessionId())
	ctrl, err := ingress.admit(ctx, key, open, map[events.Kind]struct{}{events.KindDNS: {}}, batches[0])
	require.NoError(t, err)
	require.Equal(t, eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, ctrl.GetKind())
	require.Equal(t, uint64(1), ctrl.GetCumulativeAckSequence())
	require.NoError(t, spool.Ack(open.GetSourceNodeId(), open.GetProducerSessionId(), ctrl.GetCumulativeAckSequence()))
	require.False(t, spool.HasPending())
}

func TestEventIngressAuthorizationRejectsPacketAndFallbackRegistrations(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "processor-a", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)

	_, err = p.RegisterHunter(context.Background(), &management.HunterRegistration{
		HunterId: "packet-hunter",
		EventForwarding: &management.EventForwardingCapabilities{
			RequestedMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
		},
	})
	require.NoError(t, err)
	require.False(t, hasEventRegistration(p, eventIngressOpen("packet-hunter", eventsv1.EventKind_EVENT_KIND_DNS)))

	fallback := eventForwardingCapabilities(int32(eventsv1.EventKind_EVENT_KIND_DNS))
	fallback.EventApiMajors = []uint32{2}
	fallback.AllowPacketFallback = true
	response, err := p.RegisterHunter(context.Background(), &management.HunterRegistration{HunterId: "fallback-hunter", EventForwarding: fallback})
	require.NoError(t, err)
	require.Equal(t, management.ForwardingMode_FORWARDING_MODE_PACKETS, response.AcceptedForwardingMode)
	require.False(t, hasEventRegistration(p, eventIngressOpen("fallback-hunter", eventsv1.EventKind_EVENT_KIND_DNS)))
}

func TestEventIngressAuthorizationEnforcesAcceptedKinds(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "processor-a", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	_, err = p.RegisterHunter(context.Background(), &management.HunterRegistration{
		HunterId:        "event-hunter",
		EventForwarding: eventForwardingCapabilities(int32(eventsv1.EventKind_EVENT_KIND_DNS)),
	})
	require.NoError(t, err)

	require.True(t, hasEventRegistration(p, eventIngressOpen("event-hunter", eventsv1.EventKind_EVENT_KIND_DNS)))
	require.False(t, hasEventRegistration(p, eventIngressOpen("event-hunter", eventsv1.EventKind_EVENT_KIND_HTTP)))
	require.False(t, hasEventRegistration(p, eventIngressOpen("event-hunter", eventsv1.EventKind_EVENT_KIND_DNS, eventsv1.EventKind_EVENT_KIND_HTTP)))
}

func TestEventIngressAuthorizationUsesLatestRegistration(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "processor-a", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	_, err = p.RegisterHunter(context.Background(), &management.HunterRegistration{
		HunterId:        "hunter-a",
		EventForwarding: eventForwardingCapabilities(int32(eventsv1.EventKind_EVENT_KIND_DNS)),
	})
	require.NoError(t, err)
	open := eventIngressOpen("hunter-a", eventsv1.EventKind_EVENT_KIND_DNS)
	require.True(t, hasEventRegistration(p, open))

	_, err = p.RegisterHunter(context.Background(), &management.HunterRegistration{
		HunterId: "hunter-a",
		EventForwarding: &management.EventForwardingCapabilities{
			RequestedMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
		},
	})
	require.NoError(t, err)
	require.False(t, hasEventRegistration(p, open))
}

func TestEventIngressDeduplicatesAndNACKsGaps(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	broadcaster := broadcast.New()
	require.NoError(t, d.Register(broadcaster))
	require.NoError(t, d.Start(context.Background()))
	defer d.Close(context.Background())
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "memory_only"})
	require.NoError(t, err)
	b := ingressBatch(t, 1, 1)
	open := &eventsv1.EventIngressOpen{SourceNodeId: b.SourceNodeId, ProducerSessionId: b.ProducerSessionId, SemanticProfileRevision: 1}
	ack, err := i.admit(context.Background(), ingressKey(b.SourceNodeId, b.ProducerSessionId), open, nil, b)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), ack.CumulativeAckSequence)
	ack, err = i.admit(context.Background(), ingressKey(b.SourceNodeId, b.ProducerSessionId), open, nil, b)
	require.NoError(t, err)
	assert.Equal(t, uint64(1), ack.CumulativeAckSequence)
	i.flowControl = func() int32 { return int32(data.FlowControl_FLOW_PAUSE) }
	ack, err = i.admit(context.Background(), ingressKey(b.SourceNodeId, b.ProducerSessionId), open, nil, b)
	require.NoError(t, err)
	assert.Equal(t, int32(data.FlowControl_FLOW_PAUSE), ack.FlowControl)
	gap := ingressBatch(t, 3, 2)
	ctrl, err := i.admit(context.Background(), ingressKey(b.SourceNodeId, b.ProducerSessionId), open, nil, gap)
	require.NoError(t, err)
	assert.Equal(t, eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_NACK, ctrl.Kind)
	assert.Equal(t, uint64(2), ctrl.NackBatchRanges[0].First)
	assert.Equal(t, int32(data.FlowControl_FLOW_PAUSE), ctrl.FlowControl)
}

func TestEventIngressAcceptsExplicitlyReportedSpoolGap(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	defer d.Close(context.Background())
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "memory_only"})
	require.NoError(t, err)
	b := ingressBatch(t, 2, 2)
	b.Stats = &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: b.SourceNodeId, ProducerSessionId: b.ProducerSessionId, EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 1}}}}}
	open := &eventsv1.EventIngressOpen{SourceNodeId: b.SourceNodeId, ProducerSessionId: b.ProducerSessionId, SemanticProfileRevision: 1}
	ack, err := i.admit(context.Background(), ingressKey(b.SourceNodeId, b.ProducerSessionId), open, nil, b)
	require.NoError(t, err)
	require.Equal(t, uint64(2), ack.CumulativeAckSequence)
}

func TestMemoryOnlyEventIngressResumesAfterProcessorRestart(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	defer d.Close(context.Background())

	// A memory-only processor ACKed batch 1 before crashing. The hunter removed
	// that batch from its spool and can only offer the next retained batch to the
	// fresh ingress instance.
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "memory_only"})
	require.NoError(t, err)
	b := ingressBatch(t, 2, 2)
	open := &eventsv1.EventIngressOpen{SourceNodeId: b.SourceNodeId, ProducerSessionId: b.ProducerSessionId, SemanticProfileRevision: 1}
	ack, err := i.admit(context.Background(), ingressKey(b.SourceNodeId, b.ProducerSessionId), open, nil, b)
	require.NoError(t, err)
	require.Equal(t, eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, ack.Kind)
	require.Equal(t, uint64(2), ack.CumulativeAckSequence)

	// Gaps after the restart baseline are still rejected.
	gap := ingressBatch(t, 4, 4)
	ctrl, err := i.admit(context.Background(), ingressKey(b.SourceNodeId, b.ProducerSessionId), open, nil, gap)
	require.NoError(t, err)
	require.Equal(t, eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_NACK, ctrl.Kind)
	require.Equal(t, uint64(3), ctrl.NackBatchRanges[0].First)
}

func TestEventIngressLossOnlyBatchAdvancesEventHighWater(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	defer d.Close(context.Background())
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "memory_only"})
	require.NoError(t, err)
	next := ingressBatch(t, 2, 2)
	lossOnly := &eventsv1.ProtocolEventBatch{SourceNodeId: next.SourceNodeId, ProducerSessionId: next.ProducerSessionId, BatchSequence: 1, SemanticProfileRevision: 1, Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_UNSUPPORTED_EVENT, Count: 1, SourceNodeId: next.SourceNodeId, ProducerSessionId: next.ProducerSessionId, EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 1}}}}}}
	open := &eventsv1.EventIngressOpen{SourceNodeId: next.SourceNodeId, ProducerSessionId: next.ProducerSessionId, SemanticProfileRevision: 1}
	key := ingressKey(next.SourceNodeId, next.ProducerSessionId)
	ack, err := i.admit(context.Background(), key, open, nil, lossOnly)
	require.NoError(t, err)
	require.Equal(t, uint64(1), ack.CumulativeAckSequence)
	ack, err = i.admit(context.Background(), key, open, nil, next)
	require.NoError(t, err)
	require.Equal(t, uint64(2), ack.CumulativeAckSequence)
}

func TestEventIngressLossOnlyBatchBridgesRetiredBatchGap(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	defer d.Close(context.Background())
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "memory_only"})
	require.NoError(t, err)
	next := ingressBatch(t, 2, 2)
	key := ingressKey(next.SourceNodeId, next.ProducerSessionId)
	i.sessions[key] = ingressSession{}
	lossOnly := &eventsv1.ProtocolEventBatch{SourceNodeId: next.SourceNodeId, ProducerSessionId: next.ProducerSessionId, BatchSequence: 2, SemanticProfileRevision: 1, Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: next.SourceNodeId, ProducerSessionId: next.ProducerSessionId, EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 1}}}}}}
	open := &eventsv1.EventIngressOpen{SourceNodeId: next.SourceNodeId, ProducerSessionId: next.ProducerSessionId, SemanticProfileRevision: 1}

	ack, err := i.admit(context.Background(), key, open, nil, lossOnly)
	require.NoError(t, err)
	require.Equal(t, eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, ack.Kind)
	require.Equal(t, uint64(2), ack.CumulativeAckSequence)
	require.Equal(t, uint64(1), i.sessions[key].event)
}

func TestEventIngressRejectsLossOnlyHighWaterGap(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	defer d.Close(context.Background())
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "memory_only"})
	require.NoError(t, err)
	first := ingressBatch(t, 1, 10)
	key := ingressKey(first.SourceNodeId, first.ProducerSessionId)
	open := &eventsv1.EventIngressOpen{SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId, SemanticProfileRevision: 1}
	_, err = i.admit(context.Background(), key, open, nil, first)
	require.NoError(t, err)

	lossOnly := &eventsv1.ProtocolEventBatch{
		SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId,
		BatchSequence: 2, SemanticProfileRevision: 1,
		Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{
			Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1,
			SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId,
			EventSequenceRanges: []*eventsv1.SequenceRange{{First: 12, Last: 12}},
		}}},
	}
	_, err = i.admit(context.Background(), key, open, nil, lossOnly)
	require.ErrorContains(t, err, "leaves a gap")
	require.Equal(t, uint64(10), i.sessions[key].event)

	lossOnly.Stats.Losses[0].Count = 2
	lossOnly.Stats.Losses[0].EventSequenceRanges[0].First = 11
	ack, err := i.admit(context.Background(), key, open, nil, lossOnly)
	require.NoError(t, err)
	require.Equal(t, uint64(2), ack.GetCumulativeAckSequence())
	require.Equal(t, uint64(12), i.sessions[key].event)
}

func TestEventIngressRejectsTrailingLossHighWaterGap(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	defer d.Close(context.Background())
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "memory_only"})
	require.NoError(t, err)
	first := ingressBatch(t, 1, 10)
	key := ingressKey(first.SourceNodeId, first.ProducerSessionId)
	open := &eventsv1.EventIngressOpen{SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId, SemanticProfileRevision: 1}
	_, err = i.admit(context.Background(), key, open, nil, first)
	require.NoError(t, err)

	next := ingressBatch(t, 2, 11)
	next.Stats = &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{
		Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1,
		SourceNodeId: next.SourceNodeId, ProducerSessionId: next.ProducerSessionId,
		EventSequenceRanges: []*eventsv1.SequenceRange{{First: 13, Last: 13}},
	}}}
	_, err = i.admit(context.Background(), key, open, nil, next)
	require.ErrorContains(t, err, "leaves a gap")
	require.Equal(t, uint64(10), i.sessions[key].event)
}

func TestEventIngressAcceptsLossOverlappingPriorCoverage(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	defer d.Close(context.Background())
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "memory_only"})
	require.NoError(t, err)
	first := ingressBatch(t, 1, 1)
	key := ingressKey(first.SourceNodeId, first.ProducerSessionId)
	open := &eventsv1.EventIngressOpen{SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId, SemanticProfileRevision: 1}
	_, err = i.admit(context.Background(), key, open, nil, first)
	require.NoError(t, err)
	overlap := ingressBatch(t, 2, 2)
	overlap.Stats = &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: overlap.SourceNodeId, ProducerSessionId: overlap.ProducerSessionId, EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 1}}}}}

	ack, err := i.admit(context.Background(), key, open, nil, overlap)
	require.NoError(t, err)
	require.Equal(t, uint64(2), ack.GetCumulativeAckSequence())
}

func TestEventIngressRejectsPartialCrossBatchOverlap(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	defer d.Close(context.Background())
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "memory_only"})
	require.NoError(t, err)
	first := ingressBatch(t, 1, 1)
	open := &eventsv1.EventIngressOpen{SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId, SemanticProfileRevision: 1}
	_, err = i.admit(context.Background(), ingressKey(first.SourceNodeId, first.ProducerSessionId), open, nil, first)
	require.NoError(t, err)
	overlap := ingressBatch(t, 2, 2)
	overlap.Events = append([]*eventsv1.ProtocolEvent{first.Events[0]}, overlap.Events...)
	overlap.FirstEventSequence = 1
	require.ErrorContains(t, func() error {
		_, admitErr := i.admit(context.Background(), ingressKey(first.SourceNodeId, first.ProducerSessionId), open, nil, overlap)
		return admitErr
	}(), "overlaps")
}

func TestReliableEventIngressWALSurvivesReopen(t *testing.T) {
	dir := t.TempDir()
	wal, err := openEventWAL(dir, 1<<20)
	require.NoError(t, err)
	b := ingressBatch(t, 1, 1)
	require.NoError(t, wal.append(b))
	require.NoError(t, wal.close())
	reopened, err := openEventWAL(dir, 1<<20)
	require.NoError(t, err)
	defer reopened.close()
	count := 0
	require.NoError(t, reopened.replay(func(got *eventsv1.ProtocolEventBatch) error {
		count++
		assert.Equal(t, b.SourceNodeId, got.SourceNodeId)
		return nil
	}))
	assert.Equal(t, 1, count)
}

func TestEventWALReplayTruncatesTornFinalRecord(t *testing.T) {
	for _, test := range []struct {
		name string
		tail []byte
	}{
		{name: "partial header", tail: []byte{0, 0, 0}},
		{name: "partial payload", tail: []byte{0, 0, 0, 10, 0, 0, 0, 0, 1, 2, 3}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			wal, err := openEventWAL(dir, 1<<20)
			require.NoError(t, err)
			require.NoError(t, wal.append(ingressBatch(t, 1, 1)))
			validSize := wal.size
			_, err = wal.file.Write(test.tail)
			require.NoError(t, err)
			require.NoError(t, wal.file.Sync())
			require.NoError(t, wal.close())

			reopened, err := openEventWAL(dir, 1<<20)
			require.NoError(t, err)
			count := 0
			require.NoError(t, reopened.replay(func(*eventsv1.ProtocolEventBatch) error {
				count++
				return nil
			}))
			require.Equal(t, 1, count)
			require.Equal(t, validSize, reopened.size)
			info, err := reopened.file.Stat()
			require.NoError(t, err)
			require.Equal(t, validSize, info.Size())
			require.NoError(t, reopened.close())
		})
	}
}

func TestReliableEventIngressDispatchesAfterDurableAdmission(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	broadcaster := broadcast.New()
	require.NoError(t, d.Register(broadcaster))
	require.NoError(t, d.Start(context.Background()))
	defer d.Close(context.Background())
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "reliable", WALDirectory: t.TempDir()})
	require.NoError(t, err)
	defer func() {
		i.stopRetry()
		require.NoError(t, i.wal.close())
	}()
	b := ingressBatch(t, 1, 1)
	open := &eventsv1.EventIngressOpen{SourceNodeId: b.SourceNodeId, ProducerSessionId: b.ProducerSessionId, SemanticProfileRevision: 1}
	ack, err := i.admit(context.Background(), ingressKey(b.SourceNodeId, b.ProducerSessionId), open, nil, b)
	require.NoError(t, err)
	require.Equal(t, uint64(1), ack.CumulativeAckSequence)
	require.Eventually(t, func() bool { return broadcaster.Stats().Published == 1 }, time.Second, time.Millisecond)
}

func TestReliableEventIngressRejectsBatchLargerThanDispatcherCapacityBeforeWALAppend(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 1})
	require.NoError(t, err)
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "reliable", WALDirectory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() {
		i.stopRetry()
		require.NoError(t, i.wal.close())
	})

	b := ingressBatchWithEventCount(t, 1, 2)
	open := &eventsv1.EventIngressOpen{SourceNodeId: b.SourceNodeId, ProducerSessionId: b.ProducerSessionId, SemanticProfileRevision: 1}
	ctrl, err := i.admit(context.Background(), ingressKey(b.SourceNodeId, b.ProducerSessionId), open, nil, b)
	require.Nil(t, ctrl)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))
	require.ErrorContains(t, err, "contains 2 events")
	require.ErrorContains(t, err, "capacity is 1")
	require.Zero(t, i.wal.size, "an impossible batch must not cross the durable ACK boundary")
	require.Empty(t, i.sessions)
	require.Empty(t, i.pending)
}

func TestReliableEventIngressCapacityCheckAllowsEmptyAndLossOnlyBatches(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 1})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "reliable", WALDirectory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() {
		i.stopRetry()
		require.NoError(t, d.Close(context.Background()))
		require.NoError(t, i.wal.close())
	})

	empty := &eventsv1.ProtocolEventBatch{SourceNodeId: "node-a", ProducerSessionId: "session-a", BatchSequence: 1, SemanticProfileRevision: 1}
	open := &eventsv1.EventIngressOpen{SourceNodeId: empty.SourceNodeId, ProducerSessionId: empty.ProducerSessionId, SemanticProfileRevision: 1}
	ack, err := i.admit(context.Background(), ingressKey(empty.SourceNodeId, empty.ProducerSessionId), open, nil, empty)
	require.NoError(t, err)
	require.Equal(t, uint64(1), ack.CumulativeAckSequence)

	lossOnly := &eventsv1.ProtocolEventBatch{
		SourceNodeId: "node-a", ProducerSessionId: "session-a", BatchSequence: 2, SemanticProfileRevision: 1,
		Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{
			Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 2, SourceNodeId: "node-a", ProducerSessionId: "session-a",
			EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 2}},
		}}},
	}
	ack, err = i.admit(context.Background(), ingressKey(lossOnly.SourceNodeId, lossOnly.ProducerSessionId), open, nil, lossOnly)
	require.NoError(t, err)
	require.Equal(t, uint64(2), ack.CumulativeAckSequence)
}

func TestReliableEventIngressRecoveryExplainsBatchLargerThanDispatcherCapacity(t *testing.T) {
	dir := t.TempDir()
	w, err := openEventWAL(dir, 1<<20)
	require.NoError(t, err)
	require.NoError(t, w.append(ingressBatchWithEventCount(t, 1, 2)))
	require.NoError(t, w.close())

	d, err := events.NewDispatcher(events.Config{QueueSize: 1})
	require.NoError(t, err)
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "reliable", WALDirectory: dir})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, i.wal.close()) })

	err = i.recover()
	require.ErrorContains(t, err, "batch contains 2 events but dispatcher queue capacity is 1")
	require.ErrorContains(t, err, "increase the processor event queue size to at least 2")
	require.Empty(t, i.sessions)
}

func TestReliableEventIngressRecoverySkipsCheckpointedBatchAboveCurrentCapacity(t *testing.T) {
	dir := t.TempDir()
	batch := ingressBatchWithEventCount(t, 1, 2)
	key := ingressKey(batch.SourceNodeId, batch.ProducerSessionId)
	w, err := openEventWAL(dir, 1<<20)
	require.NoError(t, err)
	require.NoError(t, w.append(batch))
	require.NoError(t, w.checkpoint(map[ingressSessionKey]ingressSession{
		key: {batch: 1, event: batch.LastEventSequence},
	}))
	require.NoError(t, w.close())

	d, err := events.NewDispatcher(events.Config{QueueSize: 1})
	require.NoError(t, err)
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "reliable", WALDirectory: dir})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, i.wal.close()) })

	require.NoError(t, i.recover())
	require.Equal(t, ingressSession{batch: 1, event: batch.LastEventSequence}, i.sessions[key])
	require.Equal(t, i.sessions, i.delivered)
}

type gatedIngressSink struct {
	gate        chan struct{}
	releaseOnce sync.Once
	mu          sync.Mutex
	events      []events.Event
}

func (s *gatedIngressSink) HandleEvent(_ context.Context, event events.Event) error {
	<-s.gate
	s.mu.Lock()
	s.events = append(s.events, event)
	s.mu.Unlock()
	return nil
}

func (*gatedIngressSink) Flush(context.Context) error { return nil }
func (*gatedIngressSink) Close(context.Context) error { return nil }
func (s *gatedIngressSink) release()                  { s.releaseOnce.Do(func() { close(s.gate) }) }

func TestReliableEventIngressRetriesFullDispatcherWithoutRestart(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 2, SinkQueueSize: 2})
	require.NoError(t, err)
	sink := &gatedIngressSink{gate: make(chan struct{})}
	require.NoError(t, d.Register(sink))
	require.NoError(t, d.Start(context.Background()))

	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "reliable", WALDirectory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() {
		sink.release()
		i.stopRetry()
		require.NoError(t, d.Close(context.Background()))
		require.NoError(t, i.wal.close())
	})
	var dispatcherFull atomic.Bool
	dispatcherFull.Store(true)
	realEnqueue := i.enqueueBatch
	i.enqueueBatch = func(batch []events.Event) bool {
		return !dispatcherFull.Load() && realEnqueue(batch)
	}
	first := ingressBatch(t, 1, 1)
	key := ingressKey(first.SourceNodeId, first.ProducerSessionId)
	open := &eventsv1.EventIngressOpen{SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId, SemanticProfileRevision: 1}
	ack, err := i.admit(context.Background(), key, open, nil, first)
	require.NoError(t, err)
	require.Equal(t, uint64(1), ack.CumulativeAckSequence)
	second := ingressBatch(t, 2, 2)
	ack, err = i.admit(context.Background(), key, open, nil, second)
	require.NoError(t, err)
	require.Equal(t, uint64(2), ack.CumulativeAckSequence)
	i.mu.Lock()
	deliveredBeforeRetry := len(i.delivered)
	i.mu.Unlock()
	require.Zero(t, deliveredBeforeRetry, "a full dispatcher must leave both durable batches pending")

	dispatcherFull.Store(false)
	sink.release()
	require.Eventually(t, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		var sequences []uint64
		for _, event := range sink.events {
			if event.Envelope().NodeID == first.SourceNodeId {
				sequences = append(sequences, event.Envelope().EventSequence)
			}
		}
		return len(sequences) == 2 && sequences[0] == 1 && sequences[1] == 2
	}, time.Second, time.Millisecond)
	i.mu.Lock()
	delivered := i.delivered[key]
	i.mu.Unlock()
	require.Equal(t, ingressSession{batch: 2, event: 2}, delivered)

}

func TestReliableEventIngressRetainsAckedUndispatchedBatchForRecovery(t *testing.T) {
	dir := t.TempDir()
	stopped, err := events.NewDispatcher(events.Config{QueueSize: 1})
	require.NoError(t, err)
	ingress, err := newEventIngress(EventIngressPolicy{Dispatcher: stopped, Profile: "reliable", WALDirectory: dir})
	require.NoError(t, err)
	defer ingress.stopRetry()
	b := ingressBatch(t, 1, 1)
	open := &eventsv1.EventIngressOpen{SourceNodeId: b.SourceNodeId, ProducerSessionId: b.ProducerSessionId, SemanticProfileRevision: 1}
	key := ingressKey(b.SourceNodeId, b.ProducerSessionId)
	ack, err := ingress.admit(context.Background(), key, open, nil, b)
	require.NoError(t, err)
	require.Equal(t, uint64(1), ack.CumulativeAckSequence)
	require.Equal(t, ingressSession{batch: 1, event: 1}, ingress.sessions[key])
	require.Empty(t, ingress.delivered)
	require.False(t, ingressSessionsEqual(ingress.sessions, ingress.delivered))
	ingress.stopRetry()
	require.NoError(t, ingress.wal.checkpoint(ingress.delivered))
	require.NoError(t, ingress.wal.close())

	recoveredDispatcher, err := events.NewDispatcher(events.Config{QueueSize: 2})
	require.NoError(t, err)
	require.NoError(t, recoveredDispatcher.Start(context.Background()))
	defer recoveredDispatcher.Close(context.Background())
	recovered, err := newEventIngress(EventIngressPolicy{Dispatcher: recoveredDispatcher, Profile: "reliable", WALDirectory: dir})
	require.NoError(t, err)
	defer func() {
		recovered.stopRetry()
		require.NoError(t, recovered.wal.close())
	}()
	require.NoError(t, recovered.recover())
	require.Equal(t, ingressSession{batch: 1, event: 1}, recovered.sessions[key])
	require.Equal(t, recovered.sessions, recovered.delivered)
}

func TestReliableEventIngressGapPreservesUndispatchedOrdering(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	broadcaster := broadcast.New()
	require.NoError(t, d.Register(broadcaster))
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "reliable", WALDirectory: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() {
		i.stopRetry()
		require.NoError(t, i.wal.close())
	})
	first := ingressBatch(t, 1, 1)
	key := ingressKey(first.SourceNodeId, first.ProducerSessionId)
	open := &eventsv1.EventIngressOpen{SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId, SemanticProfileRevision: 1}
	_, err = i.admit(context.Background(), key, open, nil, first)
	require.NoError(t, err)
	require.Empty(t, i.delivered, "the stopped dispatcher leaves batch one in the WAL")
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(func() { require.NoError(t, d.Close(context.Background())) })
	replacement := ingressBatch(t, 3, 3)
	replacement.Stats = &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{
		Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1,
		SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId,
		EventSequenceRanges: []*eventsv1.SequenceRange{{First: 2, Last: 2}},
	}}}
	ack, err := i.admit(context.Background(), key, open, nil, replacement)
	require.NoError(t, err)
	require.Equal(t, uint64(3), ack.CumulativeAckSequence)
	require.Eventually(t, func() bool { return broadcaster.Stats().Published == 2 }, time.Second, time.Millisecond)
	i.mu.Lock()
	delivered := i.delivered[key]
	i.mu.Unlock()
	require.Equal(t, ingressSession{batch: 3, event: 3}, delivered)
}

func TestWALRecoveryDoesNotAdvanceDedupBeforeQueueAdmission(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 1})
	require.NoError(t, err)
	dir := t.TempDir()
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "reliable", WALDirectory: dir})
	require.NoError(t, err)
	b := ingressBatch(t, 1, 1)
	require.NoError(t, i.wal.append(b))

	require.ErrorContains(t, i.recover(), "queue full")
	require.Empty(t, i.sessions)
	require.NoError(t, i.wal.close())
}

func TestWALRecoveryRestoresLossOnlyEventHighWater(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 1})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	defer d.Close(context.Background())

	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "reliable", WALDirectory: t.TempDir()})
	require.NoError(t, err)
	defer func() {
		i.stopRetry()
		require.NoError(t, i.wal.close())
	}()
	lossOnly := &eventsv1.ProtocolEventBatch{
		SourceNodeId: "node-a", ProducerSessionId: "session-a", BatchSequence: 1,
		SemanticProfileRevision: 1,
		Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{
			Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 7,
			SourceNodeId: "node-a", ProducerSessionId: "session-a",
			EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 7}},
		}}},
	}
	require.NoError(t, i.wal.append(lossOnly))
	require.NoError(t, i.recover())
	require.Equal(t, ingressSession{batch: 1, event: 7}, i.sessions[ingressKey("node-a", "session-a")])
}

func TestEventWALReplayHonorsConfiguredRecordLimit(t *testing.T) {
	dir := t.TempDir()
	w, err := openEventWAL(dir, 16<<20)
	require.NoError(t, err)
	w.maxRecordBytes = 5 << 20
	large := &eventsv1.ProtocolEventBatch{SourceNodeId: string(make([]byte, defaultIngressMaxBatchBytes+1))}
	require.NoError(t, w.append(large))
	require.NoError(t, w.close())

	reopened, err := openEventWAL(dir, 16<<20)
	require.NoError(t, err)
	defer reopened.close()
	reopened.maxRecordBytes = 5 << 20
	require.NoError(t, reopened.replay(func(*eventsv1.ProtocolEventBatch) error { return nil }))
}

func TestEventWALResetCheckpointsDrainedRecords(t *testing.T) {
	dir := t.TempDir()
	wal, err := openEventWAL(dir, 1<<20)
	require.NoError(t, err)
	require.NoError(t, wal.append(ingressBatch(t, 1, 1)))
	require.NoError(t, wal.reset())
	require.Zero(t, wal.size)
	count := 0
	require.NoError(t, wal.replay(func(*eventsv1.ProtocolEventBatch) error { count++; return nil }))
	require.Zero(t, count)
	require.NoError(t, wal.close())
}

func TestEventWALCheckpointPreservesDedupAfterReset(t *testing.T) {
	dir := t.TempDir()
	wal, err := openEventWAL(dir, 1<<20)
	require.NoError(t, err)
	sessions := map[ingressSessionKey]ingressSession{ingressKey("node", "session"): {batch: 3, event: 7}}
	require.NoError(t, wal.checkpoint(sessions))
	require.NoError(t, wal.reset())
	require.NoError(t, wal.close())
	reopened, err := openEventWAL(dir, 1<<20)
	require.NoError(t, err)
	got, err := reopened.loadCheckpoint()
	require.NoError(t, err)
	require.Equal(t, sessions, got)
	require.NoError(t, reopened.close())
}

func TestEventWALCheckpointKeepsDelimiterContainingIdentitiesDistinct(t *testing.T) {
	dir := t.TempDir()
	wal, err := openEventWAL(dir, 1<<20)
	require.NoError(t, err)
	sessions := map[ingressSessionKey]ingressSession{
		ingressKey("a\x00b", "c"): {batch: 1, event: 2},
		ingressKey("a", "b\x00c"): {batch: 3, event: 4},
	}
	require.NoError(t, wal.checkpoint(sessions))
	got, err := wal.loadCheckpoint()
	require.NoError(t, err)
	require.Equal(t, sessions, got)
	require.NoError(t, wal.close())
}

func TestEventWALLoadsLegacyCheckpoint(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "processor-events.checkpoint"), []byte(`{"node\u0000session":{"batch":3,"event":7}}`), 0o600))
	wal, err := openEventWAL(dir, 1<<20)
	require.NoError(t, err)
	got, err := wal.loadCheckpoint()
	require.NoError(t, err)
	require.Equal(t, ingressSession{batch: 3, event: 7}, got[ingressKey("node", "session")])
	require.NoError(t, wal.close())
}

func TestLossRangeCoveredAcrossOutOfOrderLossRecords(t *testing.T) {
	losses := []*eventsv1.EventLoss{
		{SourceNodeId: "node", ProducerSessionId: "session", EventSequenceRanges: []*eventsv1.SequenceRange{{First: 5, Last: 10}}},
		{SourceNodeId: "node", ProducerSessionId: "session", EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 4}}},
	}
	require.True(t, lossRangeCovered(losses, "node", "session", 1, 10))
}

func TestEventIngressAcceptsEvictionBeforeDelayedACK(t *testing.T) {
	for _, profile := range []string{"memory_only", "reliable"} {
		t.Run(profile, func(t *testing.T) {
			d, err := events.NewDispatcher(events.Config{QueueSize: 8})
			require.NoError(t, err)
			broadcaster := broadcast.New()
			require.NoError(t, d.Register(broadcaster))
			require.NoError(t, d.Start(context.Background()))
			t.Cleanup(func() { require.NoError(t, d.Close(context.Background())) })
			i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: profile, WALDirectory: t.TempDir()})
			require.NoError(t, err)
			if i.wal != nil {
				t.Cleanup(func() {
					i.stopRetry()
					require.NoError(t, i.wal.close())
				})
			}
			now := time.Unix(1000, 0)
			spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir(), Policy: eventspool.DropOldest, MaxAge: time.Hour, Clock: func() time.Time { return now }})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			first := ingressBatch(t, 1, 1)
			_, err = spool.Enqueue(first)
			require.NoError(t, err)
			key := ingressKey(first.SourceNodeId, first.ProducerSessionId)
			open := &eventsv1.EventIngressOpen{SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId, SemanticProfileRevision: 1}
			ack, err := i.admit(context.Background(), key, open, nil, first)
			require.NoError(t, err)
			// The receiver admitted batch one, but its ACK has not arrived. Two
			// expirations retire it and an unsent successor into batch three.
			for sequence := uint64(2); sequence <= 3; sequence++ {
				now = now.Add(2 * time.Hour)
				result, err := spool.Enqueue(ingressBatch(t, sequence, sequence))
				require.NoError(t, err)
				require.True(t, result.Stored)
			}
			require.NoError(t, spool.Ack(first.SourceNodeId, first.ProducerSessionId, ack.CumulativeAckSequence))
			batches := spool.Batches()
			require.Len(t, batches, 1)
			require.Equal(t, uint64(1), batches[0].Stats.Losses[0].EventSequenceRanges[0].First)
			ack, err = i.admit(context.Background(), key, open, nil, batches[0])
			require.NoError(t, err)
			require.Equal(t, uint64(3), ack.CumulativeAckSequence)
			require.NoError(t, spool.Ack(first.SourceNodeId, first.ProducerSessionId, ack.CumulativeAckSequence))
			require.False(t, spool.HasPending())
			require.Eventually(t, func() bool { return broadcaster.Stats().Published == 2 }, time.Second, time.Millisecond,
				"the replacement must dispatch immediately across the validated retired batch gap")
			ack, err = i.admit(context.Background(), key, open, nil, ingressBatch(t, 4, 4))
			require.NoError(t, err)
			require.Equal(t, uint64(4), ack.CumulativeAckSequence)
			require.Eventually(t, func() bool { return broadcaster.Stats().Published == 3 }, time.Second, time.Millisecond,
				"normal dispatch must continue after the retired batch gap")
		})
	}
}

func TestEventIngressHistoricalLossDoesNotCoverNewHole(t *testing.T) {
	d, err := events.NewDispatcher(events.Config{QueueSize: 8})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(func() { require.NoError(t, d.Close(context.Background())) })
	i, err := newEventIngress(EventIngressPolicy{Dispatcher: d, Profile: "memory_only"})
	require.NoError(t, err)
	first := ingressBatch(t, 1, 1)
	key := ingressKey(first.SourceNodeId, first.ProducerSessionId)
	open := &eventsv1.EventIngressOpen{SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId, SemanticProfileRevision: 1}
	_, err = i.admit(context.Background(), key, open, nil, first)
	require.NoError(t, err)
	lossOnly := &eventsv1.ProtocolEventBatch{SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId, BatchSequence: 3, SemanticProfileRevision: 1, Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 2, SourceNodeId: first.SourceNodeId, ProducerSessionId: first.ProducerSessionId, EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 1}, {First: 3, Last: 3}}}}}}
	_, err = i.admit(context.Background(), key, open, nil, lossOnly)
	require.ErrorContains(t, err, "leaves a gap")
	require.Equal(t, uint64(1), i.sessions[key].event)
	lossOnly.Stats.Losses[0].Count = 1
	lossOnly.Stats.Losses[0].EventSequenceRanges = lossOnly.Stats.Losses[0].EventSequenceRanges[:1]
	ack, err := i.admit(context.Background(), key, open, nil, lossOnly)
	require.NoError(t, err)
	require.Equal(t, uint64(3), ack.CumulativeAckSequence)
	require.Equal(t, uint64(1), i.sessions[key].event)
}

func hasEventRegistration(p *Processor, open *eventsv1.EventIngressOpen) bool {
	_, _, err := p.pinEventRegistration(context.Background(), open)
	return err == nil
}

func (i *eventIngress) admit(ctx context.Context, key ingressSessionKey, open *eventsv1.EventIngressOpen, kinds map[events.Kind]struct{}, batch *eventsv1.ProtocolEventBatch) (*eventsv1.EventIngressControl, error) {
	return i.admitRegistered(ctx, nil, key, open, kinds, batch)
}
