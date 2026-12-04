//go:build hunter || all

package hunter

import (
	"errors"
	"reflect"
	"sync"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
)

// eventDestinationProducer belongs to one private hunter dispatcher. Dispatcher
// serializes each Assign/AssignmentError pair under its admission lock. The
// reporter describes that attempt, so a deliberate block or retired session
// cannot report an exhausted producer or an earlier storage fault as a new fault.
type eventDestinationProducer struct {
	mu       sync.Mutex
	spool    *eventspool.Spool
	producer *events.Producer
	policy   eventspool.SessionPolicy
	fault    error
	soft     bool
	allowed  func() bool
}

func newEventDestinationProducer(spool *eventspool.Spool, producer *events.Producer, allowed ...func() bool) (events.IdentityAssigner, error) {
	if spool == nil || producer == nil {
		return nil, errors.New("event destination production requires a spool and producer")
	}
	policy, present := spool.SessionPolicy()
	if !present || policy.SourceNodeID != producer.NodeID() || policy.ProducerSessionID != producer.SessionID() {
		return nil, errors.New("event destination producer does not own the spool session")
	}
	p := &eventDestinationProducer{spool: spool, producer: producer, policy: policy}
	if len(allowed) > 0 {
		p.allowed = allowed[0]
	}
	return p, nil
}

func (p *eventDestinationProducer) Assign(event events.Event) events.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.soft = false
	if p.allowed != nil && !p.allowed() {
		p.soft = true
		return nil
	}
	if event == nil || reflect.ValueOf(event).Kind() == reflect.Pointer && reflect.ValueOf(event).IsNil() {
		return nil
	}
	envelope := event.Envelope()
	identified := events.HasValidDeliveryIdentity(envelope)
	if identified && (envelope.NodeID != p.policy.SourceNodeID || envelope.ProducerSessionID != p.policy.ProducerSessionID) {
		p.soft = true
		return nil
	}
	var assigned events.Event
	err := p.spool.WithProductionAdmission(p.policy, func() {
		if p.allowed != nil && !p.allowed() {
			p.soft = true
			return
		}
		if p.fault == nil {
			assigned = p.producer.Assign(event)
		}
	})
	switch {
	case err == nil:
		return assigned
	case errors.Is(err, eventspool.ErrDestinationBlocked):
		p.soft = true
		if identified {
			// Already assigned identities still reach the sink's exact omission
			// accounting; no new identity or payload admission occurs here.
			return event
		}
	case errors.Is(err, destinationaccess.ErrStateChanged):
		p.soft = true
	default:
		if p.fault == nil {
			p.fault = err
		}
	}
	return nil
}

func (p *eventDestinationProducer) AssignmentError() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.soft {
		return nil
	}
	if p.fault != nil {
		return p.fault
	}
	return p.producer.AssignmentError()
}
