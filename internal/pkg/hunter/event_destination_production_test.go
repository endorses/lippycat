//go:build hunter || all

package hunter

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/conntrack"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
	"github.com/stretchr/testify/require"
)

func destinationProductionFixture(t *testing.T, lastSequence uint64) (*eventspool.Spool, *events.Producer, eventspool.SessionPolicy, events.IdentityAssigner) {
	t.Helper()
	p, err := events.ResumeLiveProducer("edge", "30313233343536373839616263646566", lastSequence)
	require.NoError(t, err)
	cfg := eventspool.Config{Directory: t.TempDir(), DestinationID: "central", AuthoritySPKIFingerprint: strings.Repeat("ab", 32)}
	s, err := eventspool.Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	policy := eventspool.SessionPolicy{Version: 2, DestinationID: cfg.DestinationID, AuthoritySPKIFingerprint: cfg.AuthoritySPKIFingerprint, SourceNodeID: p.NodeID(), ProducerSessionID: p.SessionID(), DeliveryProfile: "reliable", SemanticRevision: 1}
	require.NoError(t, s.BindSessionPolicy(policy))
	assigner, err := newEventDestinationProducer(s, p)
	require.NoError(t, err)
	return s, p, policy, assigner
}

func invokeDestinationAssignment(d *events.Dispatcher, entry string, event events.Event) bool {
	switch entry {
	case "identity":
		assigned := d.AssignIdentity(event)
		return assigned != nil && events.HasValidDeliveryIdentity(assigned.Envelope())
	case "enqueue":
		return d.Enqueue(event)
	case "batch":
		return d.EnqueueBatch([]events.Event{event})
	case "lossless":
		return d.EnqueueLossless(context.Background(), event)
	default:
		panic("unknown assignment entry point")
	}
}

func TestEventDestinationProductionBlocksEveryAssignmentEntryWithoutConsumingIdentity(t *testing.T) {
	for _, entry := range []string{"identity", "enqueue", "batch", "lossless"} {
		t.Run(entry, func(t *testing.T) {
			s, producer, policy, assigner := destinationProductionFixture(t, 0)
			var faults atomic.Int32
			d, err := events.NewDispatcher(events.Config{QueueSize: 8, Producer: assigner, OnTerminalError: func(error) { faults.Add(1) }})
			require.NoError(t, err)
			require.NoError(t, d.Start(context.Background()))
			t.Cleanup(func() { require.NoError(t, d.Close(context.Background())) })
			owned := assigner.Assign(events.NewDNSEvent(events.Envelope{}))
			require.EqualValues(t, 1, owned.Envelope().EventSequence)
			require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
			require.False(t, invokeDestinationAssignment(d, entry, events.NewDNSEvent(events.Envelope{})))
			require.Zero(t, faults.Load())
			require.Equal(t, owned, assigner.Assign(owned), "assigned custody survives a block")
			foreign, err := events.NewLiveProducer("other")
			require.NoError(t, err)
			require.Nil(t, assigner.Assign(foreign.Assign(events.NewDNSEvent(events.Envelope{}))))
			require.NoError(t, s.EnableDestinationAfterAuthentication(policy, s.Status().DestinationAccess))
			require.True(t, invokeDestinationAssignment(d, entry, events.NewDNSEvent(events.Envelope{})))
			require.EqualValues(t, 3, producer.Assign(events.NewDNSEvent(events.Envelope{})).Envelope().EventSequence)
			require.Zero(t, faults.Load())
		})
	}
}

func TestEventDestinationProductionPreservesExhaustionAndSoftRetiredSession(t *testing.T) {
	s, producer, policy, assigner := destinationProductionFixture(t, ^uint64(0)-1)
	last := assigner.Assign(events.NewDNSEvent(events.Envelope{}))
	require.Equal(t, ^uint64(0), last.Envelope().EventSequence)
	require.False(t, events.HasValidDeliveryIdentity(assigner.Assign(events.NewDNSEvent(events.Envelope{})).Envelope()))
	require.ErrorIs(t, assigner.(events.AssignmentErrorReporter).AssignmentError(), events.ErrProducerSequenceExhausted)
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	require.Nil(t, assigner.Assign(events.NewDNSEvent(events.Envelope{})))
	require.NoError(t, assigner.(events.AssignmentErrorReporter).AssignmentError())
	require.Equal(t, last, assigner.Assign(last))
	require.NoError(t, s.EnableDestinationAfterAuthentication(policy, s.Status().DestinationAccess))
	next, err := events.NewLiveProducer(producer.NodeID())
	require.NoError(t, err)
	policy.ProducerSessionID = next.SessionID()
	require.NoError(t, s.ResetSession(policy))
	require.Nil(t, assigner.Assign(last), "retired callback must not enter replacement custody")
	require.NoError(t, assigner.(events.AssignmentErrorReporter).AssignmentError())
	replacement, err := newEventDestinationProducer(s, next)
	require.NoError(t, err)
	require.EqualValues(t, 1, replacement.Assign(events.NewDNSEvent(events.Envelope{})).Envelope().EventSequence)
	_, err = newEventDestinationProducer(s, producer)
	require.Error(t, err)
}

func TestEventDestinationProductionStorageFailureIsTerminalWithoutNewIdentity(t *testing.T) {
	s, producer, _, assigner := destinationProductionFixture(t, 0)
	require.NoError(t, s.Close())
	var cause error
	d, err := events.NewDispatcher(events.Config{QueueSize: 8, Producer: assigner, OnTerminalError: func(err error) { cause = err }})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	require.False(t, d.Enqueue(events.NewDNSEvent(events.Envelope{})))
	require.ErrorIs(t, cause, eventspool.ErrClosed)
	require.ErrorIs(t, assigner.(events.AssignmentErrorReporter).AssignmentError(), eventspool.ErrClosed)
	require.False(t, d.Enqueue(events.NewDNSEvent(events.Envelope{})))
	require.EqualValues(t, 1, producer.Assign(events.NewDNSEvent(events.Envelope{})).Envelope().EventSequence)
	require.NoError(t, d.Close(context.Background()))
}

func TestEventDestinationProductionRecoveredStoreDoesNotClearProducerFault(t *testing.T) {
	s, producer, policy, assigner := destinationProductionFixture(t, 0)
	guard := assigner.(*eventDestinationProducer)
	// The storage owner may recover independently; a faulted dispatcher still
	// cannot resume assigning identities with an unaccounted preceding gap.
	guard.fault = eventspool.ErrDurabilityUncertain
	require.NoError(t, s.Recover())
	require.Nil(t, assigner.Assign(events.NewDNSEvent(events.Envelope{})))
	require.ErrorIs(t, guard.AssignmentError(), eventspool.ErrDurabilityUncertain)
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	require.Nil(t, assigner.Assign(events.NewDNSEvent(events.Envelope{})))
	require.NoError(t, guard.AssignmentError())
	require.NoError(t, s.EnableDestinationAfterAuthentication(policy, s.Status().DestinationAccess))
	require.Nil(t, assigner.Assign(events.NewDNSEvent(events.Envelope{})))
	require.ErrorIs(t, guard.AssignmentError(), eventspool.ErrDurabilityUncertain)
	require.EqualValues(t, 1, producer.Assign(events.NewDNSEvent(events.Envelope{})).Envelope().EventSequence)
}

func TestEventDestinationProductionRuntimeExpiryAndCloseCannotAllocateWhileBlocked(t *testing.T) {
	s, producer, policy, assigner := destinationProductionFixture(t, 0)
	var faults atomic.Int32
	d, err := events.NewDispatcher(events.Config{QueueSize: 16, Producer: assigner, OnTerminalError: func(error) { faults.Add(1) }})
	require.NoError(t, err)
	var clock atomic.Int64
	clock.Store(time.Unix(100, 0).UnixNano())
	now := func() time.Time { return time.Unix(0, clock.Load()) }
	r, err := eventanalysis.New(eventanalysis.Config{Dispatcher: d, Connections: conntrack.Config{IdleTimeout: 20 * time.Millisecond, HalfOpenTimeout: 20 * time.Millisecond}, LiveExpiry: true, ExpiryInterval: 5 * time.Millisecond, Now: now})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	p := &data.CapturedPacket{TimestampNs: now().UnixNano(), LinkType: 1, Metadata: &data.PacketMetadata{SrcIp: "192.0.2.1", DstIp: "192.0.2.53", SrcPort: 40000, DstPort: 53, Transport: "udp", Protocol: "DNS", Dns: &data.DNSMetadata{QueryName: "example.test", QueryType: "A", QueryClass: "IN"}}}
	require.NoError(t, r.ObserveCaptured(eventanalysis.Source{NodeID: producer.NodeID(), CaptureSource: "live"}, []*data.CapturedPacket{p}))
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	clock.Add(int64(time.Hour))
	require.Eventually(t, func() bool { return d.Stats().UnassignedRefusals > 0 }, time.Second, 5*time.Millisecond, "asynchronous expiry must use the guarded dispatcher")
	r.Expire(now().Add(time.Hour))
	r.Close()
	require.NoError(t, d.Close(context.Background()))
	require.Positive(t, d.Stats().UnassignedRefusals, "runtime finalization uses the guarded dispatcher")
	require.Zero(t, faults.Load())
	require.NoError(t, s.EnableDestinationAfterAuthentication(policy, s.Status().DestinationAccess))
	require.EqualValues(t, 2, assigner.Assign(events.NewDNSEvent(events.Envelope{})).Envelope().EventSequence)
}

func TestEventDestinationProductionAssignedPrefixRetainsExactOmission(t *testing.T) {
	s, _, policy, assigner := destinationProductionFixture(t, 0)
	client, err := eventforwarding.New(eventforwarding.Config{SourceNodeID: policy.SourceNodeID, ProducerSessionID: policy.ProducerSessionID, Destination: eventdest.Binding{DestinationID: policy.DestinationID, AuthoritySPKIFingerprint: policy.AuthoritySPKIFingerprint}}, s)
	require.NoError(t, err)
	sink, err := eventforwarding.NewSink(client, 1, policy.SemanticRevision)
	require.NoError(t, err)
	d, err := events.NewDispatcher(events.Config{QueueSize: 8, Producer: assigner})
	require.NoError(t, err)
	require.NoError(t, d.Register(sink))
	require.NoError(t, d.Start(context.Background()))
	assigned := d.AssignIdentity(events.NewDNSEvent(events.Envelope{}))
	require.NotNil(t, assigned)
	require.NoError(t, s.BlockDestination(destinationaccess.ReasonOperatorBlock))
	require.True(t, d.Enqueue(assigned))
	require.False(t, d.Enqueue(events.NewDNSEvent(events.Envelope{})))
	require.NoError(t, d.Close(context.Background()))
	if s.HasPendingLosses() {
		require.Empty(t, s.Batches())
		_, err = s.FlushPendingLosses(policy.SourceNodeID, policy.ProducerSessionID, 1, policy.SemanticRevision)
		require.NoError(t, err)
	}
	var first, last uint64
	for _, batch := range s.Batches() {
		require.Empty(t, batch.GetEvents(), "a blocked assigned prefix may only produce loss custody")
		for _, loss := range batch.GetStats().GetLosses() {
			for _, sequence := range loss.GetEventSequenceRanges() {
				first, last = sequence.GetFirst(), sequence.GetLast()
			}
		}
	}
	require.EqualValues(t, 1, first)
	require.EqualValues(t, 1, last)
}
