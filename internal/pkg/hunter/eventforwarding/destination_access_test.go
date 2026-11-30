package eventforwarding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/events/protoadapter"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/endorses/lippycat/internal/pkg/hunter/pacing"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/proto"
)

type accessEventStream struct {
	*fakeStream
	ctx     context.Context
	headers metadata.MD
}

func (s *accessEventStream) Header() (metadata.MD, error) { return s.headers, nil }
func (s *accessEventStream) Context() context.Context     { return s.ctx }

type accessEventFixture struct {
	client   *Client
	spool    *eventspool.Spool
	producer *events.Producer
	policy   eventspool.SessionPolicy
	peer     context.Context
	headers  metadata.MD
}

func newAccessEventFixture(t *testing.T, clock pacing.Clock, retentionClock func() time.Time, maxAge time.Duration) *accessEventFixture {
	t.Helper()
	// Use a real verified TLS connection state for the bound sender's peer check.
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(server.Close)
	response, err := server.Client().Get(server.URL)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.NotEmpty(t, response.TLS.VerifiedChains)
	sum := sha256.Sum256(response.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
	binding := eventdest.Binding{DestinationID: "receiver", AuthoritySPKIFingerprint: hex.EncodeToString(sum[:])}
	peerContext := peer.NewContext(t.Context(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: *response.TLS}})
	producer, err := events.NewLiveProducer("sensor")
	require.NoError(t, err)
	spool, err := eventspool.Open(eventspool.Config{Directory: t.TempDir(), DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint, Clock: retentionClock, MaxAge: maxAge})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	policy := eventspool.SessionPolicy{Version: 2, DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint, SourceNodeID: "sensor", ProducerSessionID: producer.SessionID(), DeliveryProfile: "reliable", SemanticRevision: 1}
	require.NoError(t, spool.BindSessionPolicy(policy))
	client, err := New(Config{SourceNodeID: "sensor", ProducerSessionID: producer.SessionID(), Destination: binding, Clock: clock}, spool)
	require.NoError(t, err)
	headers, err := eventdest.ResponseHeaders(binding.DestinationID)
	require.NoError(t, err)
	return &accessEventFixture{client, spool, producer, policy, peerContext, headers}
}

func (f *accessEventFixture) enqueue(t *testing.T, sequence uint64) *eventsv1.ProtocolEventBatch {
	t.Helper()
	batch, err := protoadapter.ToProtoBatch("sensor", f.producer.SessionID(), sequence, []events.Event{negotiatedNTP(f.producer)}, nil, 1)
	require.NoError(t, err)
	result, err := f.client.Enqueue(batch)
	require.NoError(t, err)
	require.True(t, result.Stored)
	retained := f.spool.Batches()
	return retained[len(retained)-1]
}

func (f *accessEventFixture) stream(flow data.FlowControl) *accessEventStream {
	wire := &fakeStream{controls: make(chan *eventsv1.EventIngressControl, 8)}
	wire.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACCEPTED, AcceptedProfile: eventsv1.IngressProfile_INGRESS_PROFILE_RELIABLE, FlowControl: int32(flow)}
	return &accessEventStream{wire, f.peer, f.headers}
}

func TestBlockedEventSenderReportsLossWithoutCustodyAdvanceAndResumes(t *testing.T) {
	f := newAccessEventFixture(t, nil, nil, 0)
	original := f.enqueue(t, 1)
	carrier := &eventsv1.ProtocolEventBatch{SourceNodeId: "sensor", ProducerSessionId: f.producer.SessionID(), BatchSequence: 2, SemanticProfileRevision: 1,
		Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: "sensor", ProducerSessionId: f.producer.SessionID(), EventSequenceRanges: []*eventsv1.SequenceRange{{First: 2, Last: 2}}}}}}
	_, err := f.client.Enqueue(carrier)
	require.NoError(t, err)
	require.NoError(t, f.spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	blocked := f.spool.Status().DestinationAccess
	stream := f.stream(data.FlowControl_FLOW_CONTINUE)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reported := make(chan *eventsv1.ProtocolEventBatch, 1)
	done := make(chan error, 1)
	go func() {
		done <- f.client.ServeNegotiatedWithLossReporter(ctx, stream, fakeStreamCancel(stream.fakeStream), protoadapter.SupportedKinds(false), func() error { return nil }, func(_ context.Context, batch *eventsv1.ProtocolEventBatch) error {
			reported <- batch
			return nil
		})
	}()
	select {
	case batch := <-reported:
		require.True(t, proto.Equal(carrier, batch))
	case <-time.After(3 * time.Second):
		t.Fatal("blocked loss-only custody did not progress")
	}
	require.Len(t, f.spool.Batches(), 2, "independent loss reporting cannot retire the unsent ordinary prefix")
	require.Len(t, stream.messages(), 1)
	frontier, err := f.spool.OfferedThrough("sensor", f.producer.SessionID())
	require.NoError(t, err)
	require.Zero(t, frontier)
	require.Equal(t, blocked, f.spool.Status().DestinationAccess)
	require.NoError(t, f.spool.EnableDestinationAfterAuthentication(f.policy, blocked))
	require.Eventually(t, func() bool { return len(stream.messages()) == 3 }, time.Second, time.Millisecond)
	require.True(t, proto.Equal(original, stream.messages()[1].GetBatch()))
	require.True(t, proto.Equal(carrier, stream.messages()[2].GetBatch()))
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 2}
	require.Eventually(t, func() bool { return !f.spool.HasPending() }, time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
}

func TestEventBlockDuringPacingPreservesOfferAndAdmittedReceipt(t *testing.T) {
	clock := manualclock.New()
	f := newAccessEventFixture(t, clock, nil, 0)
	f.enqueue(t, 1)
	original := f.enqueue(t, 2)
	stream := f.stream(data.FlowControl_FLOW_SLOW)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- f.client.Serve(ctx, stream, fakeStreamCancel(stream.fakeStream)) }()
	require.Eventually(t, func() bool { return len(stream.messages()) == 2 }, time.Second, time.Millisecond)
	awaitEventDeadline(t, clock)
	require.NoError(t, f.spool.BlockDestination(destinationaccess.ReasonPermissionDenied))
	blocked := f.spool.Status().DestinationAccess
	clock.Advance(time.Second)
	stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 1, FlowControl: int32(data.FlowControl_FLOW_SLOW)}
	require.Eventually(t, func() bool { return !f.spool.Contains("sensor", f.producer.SessionID(), 1) }, time.Second, time.Millisecond)
	require.Len(t, stream.messages(), 2)
	frontier, err := f.spool.OfferedThrough("sensor", f.producer.SessionID())
	require.NoError(t, err)
	require.EqualValues(t, 1, frontier)
	require.Zero(t, f.client.pacer.Remaining(), "blocked candidate did not consume pacing")
	require.NoError(t, f.spool.EnableDestinationAfterAuthentication(f.policy, blocked))
	require.Eventually(t, func() bool { return len(stream.messages()) == 3 }, time.Second, time.Millisecond)
	require.True(t, proto.Equal(original, stream.messages()[2].GetBatch()))
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
}

func TestBlockedEventSinkRetainsExactOmissionAndCanEnable(t *testing.T) {
	f := newAccessEventFixture(t, nil, nil, 0)
	sink, err := NewSink(f.client, 1, 1)
	require.NoError(t, err)
	require.NoError(t, f.spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	blocked := f.spool.Status().DestinationAccess
	first := negotiatedNTP(f.producer)
	require.NoError(t, sink.HandleEvent(t.Context(), first))
	require.Nil(t, sink.failed)
	require.EqualValues(t, 1, sink.nextBatchSequence)
	require.Empty(t, f.spool.Batches())
	require.True(t, f.spool.HasPendingLosses())
	require.NoError(t, f.spool.EnableDestinationAfterAuthentication(f.policy, blocked))
	require.NoError(t, sink.HandleEvent(t.Context(), negotiatedNTP(f.producer)))
	batches := f.spool.Batches()
	require.Len(t, batches, 1)
	require.Len(t, batches[0].Events, 1)
	require.EqualValues(t, 2, batches[0].FirstEventSequence)
	require.Equal(t, eventsv1.LossKind_LOSS_KIND_POLICY_OMISSION, batches[0].Stats.Losses[0].Kind)
	require.EqualValues(t, 1, batches[0].Stats.Losses[0].EventSequenceRanges[0].First)
	require.EqualValues(t, 1, batches[0].Stats.Losses[0].EventSequenceRanges[0].Last)
	require.NoError(t, protoadapter.ValidateBatch(batches[0]))
}

func TestBlockedEventSinkPersistsPolicyOmissionWithoutAssigningBatch(t *testing.T) {
	binding := eventdest.Binding{DestinationID: "receiver", AuthoritySPKIFingerprint: strings.Repeat("a", 64)}
	config := eventspool.Config{Directory: t.TempDir(), DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint}
	spool, err := eventspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	producer, err := events.NewLiveProducer("sensor")
	require.NoError(t, err)
	policy := eventspool.SessionPolicy{Version: 2, DestinationID: binding.DestinationID, AuthoritySPKIFingerprint: binding.AuthoritySPKIFingerprint,
		SourceNodeID: "sensor", ProducerSessionID: producer.SessionID(), DeliveryProfile: "reliable", SemanticRevision: 1}
	require.NoError(t, spool.BindSessionPolicy(policy))
	var notices []lossNotification
	client, err := New(Config{SourceNodeID: policy.SourceNodeID, ProducerSessionID: policy.ProducerSessionID, Destination: binding,
		OnLoss: func(kind eventsv1.LossKind, count uint64) {
			notices = append(notices, lossNotification{kind: kind, count: count})
		}}, spool)
	require.NoError(t, err)
	sink, err := NewSink(client, 1, 1)
	require.NoError(t, err)
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	require.NoError(t, sink.HandleEvent(t.Context(), negotiatedNTP(producer)))

	require.Equal(t, []lossNotification{{kind: eventsv1.LossKind_LOSS_KIND_POLICY_OMISSION, count: 1}}, notices)
	require.False(t, client.LossMetadataSnapshot().Terminal)
	require.EqualValues(t, 1, sink.nextBatchSequence)
	require.Empty(t, spool.Batches())
	want := []eventspool.LossKindSnapshot{{Kind: eventsv1.LossKind_LOSS_KIND_POLICY_OMISSION, ExactEvents: 1, RangeUnits: 1}}
	require.Equal(t, want, spool.LossMetadataSnapshot().Pending)
	require.NoError(t, spool.Close())
	recovered, err := eventspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, recovered.Close()) })
	require.Equal(t, want, recovered.LossMetadataSnapshot().Pending)
	require.Equal(t, destinationaccess.Blocked, recovered.Status().DestinationAccess.Mode)
	_, err = recovered.FlushPendingLosses(policy.SourceNodeID, policy.ProducerSessionID, 1, 1)
	require.NoError(t, err)
	carriers := recovered.Batches()
	require.Len(t, carriers, 1)
	require.Empty(t, carriers[0].GetEvents())
	require.NoError(t, protoadapter.ValidateBatch(carriers[0]))
	losses := carriers[0].GetStats().GetLosses()
	require.Len(t, losses, 1)
	require.Equal(t, eventsv1.LossKind_LOSS_KIND_POLICY_OMISSION, losses[0].GetKind())
	require.Len(t, losses[0].GetEventSequenceRanges(), 1)
	require.EqualValues(t, 1, losses[0].GetEventSequenceRanges()[0].GetFirst())
	require.EqualValues(t, 1, losses[0].GetEventSequenceRanges()[0].GetLast())
}

func TestIdleEventBlockWakesRetentionWithoutNewEnqueue(t *testing.T) {
	var now atomic.Int64
	var clockReads atomic.Uint64
	now.Store(time.Unix(1000, 0).UnixNano())
	f := newAccessEventFixture(t, nil, func() time.Time {
		clockReads.Add(1)
		return time.Unix(0, now.Load())
	}, time.Second)
	f.enqueue(t, 1)
	stream := f.stream(data.FlowControl_FLOW_PAUSE)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	accepted := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- f.client.ServeNegotiated(ctx, stream, fakeStreamCancel(stream.fakeStream), protoadapter.SupportedKinds(false), func() error { close(accepted); return nil })
	}()
	select {
	case <-accepted:
	case err := <-done:
		t.Fatalf("event stream failed before acceptance: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("event stream was not accepted")
	}
	before := clockReads.Load()
	require.NoError(t, f.spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	require.Eventually(t, func() bool { return clockReads.Load() > before }, time.Second, time.Millisecond,
		"access broadcast must wake maintenance from the enabled idle wait")
	require.True(t, f.spool.Contains("sensor", f.producer.SessionID(), 1), "unexpired payload remains retained")
	now.Add(int64(2 * time.Second))
	require.Eventually(t, func() bool { return !f.spool.Contains("sensor", f.producer.SessionID(), 1) }, time.Second, time.Millisecond)
	require.True(t, f.spool.HasPendingLosses())
	require.Len(t, stream.messages(), 1)
	require.Zero(t, f.spool.Status().PendingRecords)
	require.Equal(t, destinationaccess.Blocked, f.spool.Status().DestinationAccess.Mode)
	cancel()
	require.ErrorIs(t, <-done, context.Canceled)
}

type delayedEventCustodyGate struct {
	*eventspool.Spool
	binding      eventdest.Binding
	entered      chan struct{}
	resume       chan struct{}
	delayPayload bool
}

func (g *delayedEventCustodyGate) DestinationBinding() eventdest.Binding { return g.binding }
func (g *delayedEventCustodyGate) WithPayloadAdmission(admit func() error) error {
	if g.delayPayload {
		close(g.entered)
		<-g.resume
	}
	return admit()
}
func (g *delayedEventCustodyGate) WithCustodyMutation(mutate func() error) error {
	if !g.delayPayload {
		close(g.entered)
		<-g.resume
	}
	return mutate()
}

func TestDelayedBlockedSenderCannotExpireReplacementProducer(t *testing.T) {
	var now atomic.Int64
	now.Store(time.Unix(1000, 0).UnixNano())
	f := newAccessEventFixture(t, nil, func() time.Time { return time.Unix(0, now.Load()) }, time.Second)
	require.NoError(t, f.spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	config := f.client.config
	gate := &delayedEventCustodyGate{
		Spool: f.spool, binding: config.Destination, entered: make(chan struct{}), resume: make(chan struct{}),
	}
	config.SharedDestinationAccess = gate
	old, err := New(config, f.spool)
	require.NoError(t, err)
	stream := f.stream(data.FlowControl_FLOW_PAUSE)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		done <- old.Serve(ctx, stream, fakeStreamCancel(stream.fakeStream))
	}()
	resume := sync.OnceFunc(func() { close(gate.resume) })
	t.Cleanup(func() { cancel(); resume(); <-joined })
	select {
	case <-gate.entered:
	case err := <-done:
		t.Fatalf("sender stopped before retention: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("sender did not enter retention")
	}

	// Rotate the drained spool while the old sender still waits for mutation
	// admission. Retain a new batch and advance its clock past expiry.
	replacement, err := events.NewLiveProducer(config.SourceNodeID)
	require.NoError(t, err)
	next := f.policy
	next.ProducerSessionID = replacement.SessionID()
	require.NoError(t, f.spool.ResetSession(next))
	require.NoError(t, f.spool.EnableDestinationAfterAuthentication(next, f.spool.Status().DestinationAccess))
	batch, err := protoadapter.ToProtoBatch(next.SourceNodeID, next.ProducerSessionID, 1, []events.Event{negotiatedNTP(replacement)}, nil, 1)
	require.NoError(t, err)
	stored, err := f.spool.Enqueue(batch)
	require.NoError(t, err)
	require.True(t, stored.Stored)
	require.NoError(t, f.spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
	now.Add(int64(2 * time.Second))
	resume()
	serveErr := <-done
	require.True(t, f.spool.Contains(next.SourceNodeID, next.ProducerSessionID, 1), "retired sender removed the replacement batch")
	require.False(t, f.spool.HasPendingLosses())
	require.ErrorIs(t, serveErr, destinationaccess.ErrStateChanged)
	require.Len(t, stream.messages(), 1)

	require.NoError(t, f.spool.MaintainRetentionForSession(next.SourceNodeID, next.ProducerSessionID))
	require.False(t, f.spool.Contains(next.SourceNodeID, next.ProducerSessionID, 1))
	require.True(t, f.spool.HasPendingLosses())
}

func TestCancelledSenderWaitingForSpoolAdmission(t *testing.T) {
	for _, mutation := range []string{"offer", "ack", "retention", "loss offer"} {
		t.Run(mutation, func(t *testing.T) {
			var now atomic.Int64
			now.Store(time.Unix(1000, 0).UnixNano())
			f := newAccessEventFixture(t, nil, func() time.Time { return time.Unix(0, now.Load()) }, time.Second)
			if mutation == "loss offer" {
				batch := &eventsv1.ProtocolEventBatch{
					SourceNodeId: "sensor", ProducerSessionId: f.producer.SessionID(), BatchSequence: 1, SemanticProfileRevision: 1,
					Stats: &eventsv1.EventBatchStats{Losses: []*eventsv1.EventLoss{{
						Kind: eventsv1.LossKind_LOSS_KIND_TRANSPORT, Count: 1, SourceNodeId: "sensor", ProducerSessionId: f.producer.SessionID(),
						EventSequenceRanges: []*eventsv1.SequenceRange{{First: 1, Last: 1}},
					}}},
				}
				_, err := f.client.Enqueue(batch)
				require.NoError(t, err)
			} else {
				f.enqueue(t, 1)
			}
			config := f.client.config
			gate := &delayedEventCustodyGate{
				Spool: f.spool, binding: config.Destination, entered: make(chan struct{}), resume: make(chan struct{}), delayPayload: mutation == "offer",
			}
			config.SharedDestinationAccess = gate
			client, err := New(config, f.spool)
			require.NoError(t, err)
			flow := data.FlowControl_FLOW_CONTINUE
			if mutation == "retention" {
				require.NoError(t, f.spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
			}
			if mutation == "loss offer" {
				flow = data.FlowControl_FLOW_PAUSE
			}
			stream := f.stream(flow)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			var serveErr error
			var reported atomic.Bool
			go func() {
				defer close(done)
				serveErr = client.ServeNegotiatedWithLossReporter(ctx, stream, fakeStreamCancel(stream.fakeStream), protoadapter.SupportedKinds(false), func() error { return nil },
					func(context.Context, *eventsv1.ProtocolEventBatch) error { reported.Store(true); return nil })
			}()
			resume := sync.OnceFunc(func() { close(gate.resume) })
			t.Cleanup(func() { cancel(); resume(); <-done })
			var wantOffered uint64
			if mutation == "ack" {
				require.Eventually(t, func() bool { return len(stream.messages()) == 2 }, time.Second, time.Millisecond)
				stream.controls <- &eventsv1.EventIngressControl{Kind: eventsv1.EventIngressControlKind_EVENT_INGRESS_CONTROL_KIND_ACK, CumulativeAckSequence: 1}
				wantOffered = 1
			}
			select {
			case <-gate.entered:
			case <-done:
				t.Fatalf("sender returned before spool admission: %v", serveErr)
			case <-time.After(3 * time.Second):
				t.Fatal("sender did not reach spool admission")
			}
			if mutation == "retention" {
				now.Add(int64(2 * time.Second))
			}
			cancel()
			resume()
			<-done
			require.ErrorIs(t, serveErr, context.Canceled)
			require.True(t, f.spool.Contains(config.SourceNodeID, config.ProducerSessionID, 1))
			offered, err := f.spool.OfferedThrough(config.SourceNodeID, config.ProducerSessionID)
			require.NoError(t, err)
			require.Equal(t, wantOffered, offered)
			lossOffered, err := f.spool.LossOfferedThrough(config.SourceNodeID, config.ProducerSessionID)
			require.NoError(t, err)
			require.Zero(t, lossOffered)
			require.False(t, reported.Load())
		})
	}
}
