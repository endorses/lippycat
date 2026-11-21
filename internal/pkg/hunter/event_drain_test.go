//go:build hunter || all

package hunter

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/eventdest"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/stretchr/testify/require"
)

func TestEventShutdownAssignmentFenceDoesNotAllocateIdentity(t *testing.T) {
	spool, producer, _, _ := destinationProductionFixture(t, 0)
	allowed := false
	assigner, err := newEventDestinationProducer(spool, producer, func() bool { return allowed })
	require.NoError(t, err)
	require.Nil(t, assigner.Assign(events.NewDNSEvent(events.Envelope{})))
	require.NoError(t, assigner.(events.AssignmentErrorReporter).AssignmentError())
	allowed = true
	require.EqualValues(t, 1, assigner.Assign(events.NewDNSEvent(events.Envelope{})).Envelope().EventSequence)
}

func TestEventDrainWaitsForConsumerAndPreservesCustodyOnCancellation(t *testing.T) {
	spool, _, _, _ := destinationProductionFixture(t, 0)
	h := &Hunter{eventSpool: spool, eventAnalysisDone: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, h.drainAcceptedEvents(ctx), context.Canceled)
	require.False(t, spool.Status().Closed)
}

func TestEventDrainSealsAcceptedDispatcherButWaitsForReceiverCustody(t *testing.T) {
	spool, _, policy, assigner := destinationProductionFixture(t, 0)
	client, err := eventforwarding.New(eventforwarding.Config{SourceNodeID: policy.SourceNodeID, ProducerSessionID: policy.ProducerSessionID, Destination: eventdest.Binding{DestinationID: policy.DestinationID, AuthoritySPKIFingerprint: policy.AuthoritySPKIFingerprint}}, spool)
	require.NoError(t, err)
	sink, err := eventforwarding.NewSink(client, 1, policy.SemanticRevision)
	require.NoError(t, err)
	dispatcher, err := events.NewDispatcher(events.Config{QueueSize: 8, Producer: assigner})
	require.NoError(t, err)
	require.NoError(t, dispatcher.Register(sink))
	require.NoError(t, dispatcher.Start(context.Background()))
	native := &eventDrainNative{finish: func() error {
		if !dispatcher.Enqueue(events.NewDNSEvent(events.Envelope{})) {
			return errors.New("native final event refused before dispatcher seal")
		}
		return nil
	}}
	consumerDone := make(chan struct{})
	close(consumerDone)
	h := &Hunter{eventSpool: spool, eventDispatcher: dispatcher, eventAnalysisDone: consumerDone, packetProcessor: native}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.drainAcceptedEvents(ctx) }()
	require.Eventually(t, func() bool { return spool.Status().PendingRecords == 1 }, time.Second, time.Millisecond)
	require.NoError(t, spool.MarkOffered(policy.SourceNodeID, policy.ProducerSessionID, 1))
	select {
	case err := <-done:
		t.Fatalf("offering cannot settle custody: %v", err)
	default:
	}
	require.NoError(t, spool.AckOffered(policy.SourceNodeID, policy.ProducerSessionID, 1))
	require.NoError(t, <-done)
	require.False(t, dispatcher.Enqueue(events.NewDNSEvent(events.Envelope{})))
	require.NoError(t, dispatcher.Close(context.Background()))
	require.False(t, spool.Status().Closed)
}

// Native EOF can publish the last accepted message; it must precede dispatcher
// sealing and the custody target snapshot.
type eventDrainNative struct{ finish func() error }

func (*eventDrainNative) ProcessPacket(capture.PacketInfo) bool { return true }
func (p *eventDrainNative) FinishCapture(context.Context) error { return p.finish() }
