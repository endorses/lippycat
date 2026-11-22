//go:build hunter || all

package hunter

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventforwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/eventspool"
)

// eventLossStatus holds the session barrier through metadata observation so a
// shared spool cannot reset into a different producer scope mid-snapshot. It
// never flushes, expires, performs I/O or transfers ownership.
func (h *Hunter) eventLossStatus() *management.EventLossStatus {
	h.eventMu.RLock()
	defer h.eventMu.RUnlock()
	dispatcher, forwarder := h.eventDispatcher, h.eventForwarder
	out := &management.EventLossStatus{Version: 1, SourceNodeId: h.config.HunterID}
	if dispatcher != nil {
		snapshot := dispatcher.Stats()
		out.Dispatcher = &management.EventDispatchRefusalStatus{CounterEpoch: snapshot.CounterEpoch, UnassignedRefusals: snapshot.UnassignedRefusals, AssignedRefusals: snapshot.AssignedRefusals, CountersSaturated: snapshot.RefusalCountersSaturated}
	}
	if forwarder == nil {
		return out
	}
	snapshot := forwarder.LossMetadataSnapshot()
	spool := snapshot.Spool
	// A future/invalid catalog cannot be represented truthfully by version 1.
	// Publish unavailable rather than silently presenting an empty population.
	if !validLossStatusKinds(snapshot.LocalPending, spool.Pending, spool.Retained) {
		return nil
	}
	out.Producer = &management.EventLossProducerStatus{
		SourceNodeId: snapshot.SourceNodeID, ProducerSessionId: snapshot.ProducerSessionID,
		SinkAttached: snapshot.SinkAttached, LocalPending: lossKindsToStatus(snapshot.LocalPending), LocalLossGroups: uint64(snapshot.LocalLossGroups),
		Terminal: snapshot.Terminal, BatchSequenceExhausted: snapshot.BatchSequenceExhausted, CountOnlyOverflow: snapshot.CountOnlyOverflow, Saturated: snapshot.Saturated,
		Delivery: eventDeliveryToStatus(snapshot.Delivery),
		Spool: &management.EventLossSpoolStatus{
			Available: spool.Available, IdentitySet: spool.IdentitySet, Homogeneous: spool.Homogeneous,
			SourceNodeId: spool.SourceNodeID, ProducerSessionId: spool.ProducerSessionID, Durable: spool.Durable,
			Closed: spool.Status.Closed, DurabilityUncertain: spool.Status.DurabilityUncertain, CheckpointRequired: spool.Status.CheckpointRequired, CleanupFailed: spool.Status.CleanupError != "",
			Pending: lossKindsToStatus(spool.Pending), Retained: lossKindsToStatus(spool.Retained),
			PendingMetadataUnits: uint64(spool.PendingMetadataUnits), PendingMetadataBytes: uint64(spool.PendingMetadataBytes),
			PendingMetadataUnitLimit: uint64(spool.PendingMetadataUnitLimit), PendingMetadataByteLimit: uint64(spool.PendingMetadataByteLimit), PendingMetadataCapacityFull: spool.PendingMetadataCapacityFull,
			LastEventSequence: spool.LastEventSequence, LastBatchSequence: spool.LastBatchSequence,
			RetiredBatchSequence: spool.RetiredBatchSequence, OfferedBatchSequence: spool.OfferedBatchSequence, LossOfferedBatchSequence: spool.LossOfferedBatchSequence, Saturated: spool.Saturated,
			RetentionVersion: 1, RetentionAvailable: spool.Status.RetentionAvailable,
			LogicalRecordBytes: spool.Status.LogicalBytes, PhysicalRecordBytes: spool.Status.PhysicalBytes,
			PendingRecords: uint64(spool.Status.PendingRecords), OldestAgeState: string(spool.Status.OldestAgeState),
		},
	}
	if spool.Status.OldestAgeState == eventspool.OldestAgeKnown {
		out.Producer.Spool.OldestAgeNs = int64(spool.Status.OldestAge)
	}
	return out
}

func eventDeliveryToStatus(snapshot eventforwarding.DeliverySnapshot) *management.EventDeliveryCounters {
	if snapshot.CounterEpoch == "" {
		return nil
	}
	return &management.EventDeliveryCounters{
		Version: 1, CounterEpoch: snapshot.CounterEpoch, CountersSaturated: snapshot.CountersSaturated,
		BatchSendAttempts: snapshot.BatchSendAttempts, EventProductSendAttempts: snapshot.EventProductSendAttempts,
		RepeatBatchSendAttempts: snapshot.RepeatBatchSendAttempts, RepeatEventProductSendAttempts: snapshot.RepeatEventProductSendAttempts,
		UnclassifiedBatchSendAttempts: snapshot.UnclassifiedBatchSendAttempts, UnclassifiedEventProductSendAttempts: snapshot.UnclassifiedEventProductSendAttempts,
		AcknowledgedBatches: snapshot.AcknowledgedBatches, AcknowledgedEventProducts: snapshot.AcknowledgedEventProducts,
		AckControls: snapshot.ACKControls, DuplicateAckControls: snapshot.DuplicateACKControls, NonadvancingAckControls: snapshot.NonadvancingACKControls,
		IndependentLossReportAttempts: snapshot.IndependentLossReportAttempts, IndependentLossReportSuccesses: snapshot.IndependentLossReportSuccesses,
	}
}

// Snapshot owners validate their finite kind catalog before retaining metadata;
// emit only that catalog so status cardinality cannot grow with event traffic.
func lossKindsToStatus(groups []eventspool.LossKindSnapshot) []*management.EventLossKindStatus {
	out := make([]*management.EventLossKindStatus, 0, len(groups))
	for _, group := range groups {
		out = append(out, &management.EventLossKindStatus{Kind: management.EventLossObservationKind(group.Kind), CountOnly: group.CountOnly, ExactEvents: group.ExactEvents, RangeUnits: group.RangeUnits, Saturated: group.Saturated})
	}
	return out
}

func validLossStatusKinds(populations ...[]eventspool.LossKindSnapshot) bool {
	for _, groups := range populations {
		if len(groups) > 9 {
			return false
		}
		seen := [10]bool{}
		for _, group := range groups {
			if group.Kind < 1 || group.Kind > 9 || seen[group.Kind] {
				return false
			}
			seen[group.Kind] = true
		}
	}
	return true
}
