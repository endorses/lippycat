package eventforwarding

import (
	"errors"

	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
)

// LossSnapshot retains distinct local, unbatched durable, and retained-carrier
// observations. These populations must not be added as unique lost events.
// LocalPending is volatile, even for a reliable delivery profile; only explicit
// durable adoption changes that fact. Reading this snapshot never adopts it.
type LossSnapshot struct {
	SourceNodeID, ProducerSessionID string
	SinkAttached                    bool
	LocalPending                    []eventspool.LossKindSnapshot
	LocalLossGroups                 int
	Saturated                       bool
	Terminal                        bool
	BatchSequenceExhausted          bool
	CountOnlyOverflow               bool
	Spool                           eventspool.LossSnapshot
	Delivery                        DeliverySnapshot
}

// LossMetadataSnapshot reads the current sink and spool metadata without
// flushing, allocating delivery identity, expiring, offering or retiring work.
// It remains available when production is terminal, paused or disconnected.
func (c *Client) LossMetadataSnapshot() LossSnapshot {
	c.diagnosticMu.RLock()
	sink := c.diagnosticSink
	c.diagnosticMu.RUnlock()
	if sink != nil {
		return sink.LossMetadataSnapshot()
	}
	delivery, spool := c.deliveryAndSpoolSnapshot()
	return LossSnapshot{SourceNodeID: c.config.SourceNodeID, ProducerSessionID: c.config.ProducerSessionID, Spool: spool, Delivery: delivery, Saturated: spool.Saturated, BatchSequenceExhausted: spool.LastBatchSequence == ^uint64(0)}
}

func (s *Sink) LossMetadataSnapshot() LossSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	local, saturated := eventspool.SummarizeLosses(s.pendingLosses)
	delivery, spool := s.client.deliveryAndSpoolSnapshot()
	return LossSnapshot{
		SourceNodeID: s.client.config.SourceNodeID, ProducerSessionID: s.client.config.ProducerSessionID,
		SinkAttached: true, LocalPending: local, LocalLossGroups: len(s.pendingLosses), Spool: spool, Delivery: delivery,
		Saturated: saturated || spool.Saturated || s.countOnlyOverflow,
		Terminal:  s.failed != nil, CountOnlyOverflow: s.countOnlyOverflow,
		BatchSequenceExhausted: errors.Is(s.failed, errBatchSequenceExhausted) || spool.LastBatchSequence == ^uint64(0),
	}
}
