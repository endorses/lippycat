package eventspool

import (
	"sort"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"google.golang.org/protobuf/proto"
)

// LossKindSnapshot separates losses without event sequence identities from
// exact coverage. Retained summaries count observations in immutable carriers;
// their ranges may overlap and must not be added as unique lost events.
type LossKindSnapshot struct {
	Kind                               eventsv1.LossKind
	CountOnly, ExactEvents, RangeUnits uint64
	Saturated                          bool
}

// LossSnapshot is diagnostic metadata, never permission to send or retire work.
// Available is false after a failed recovery: partially loaded state cannot
// establish that custody is empty. Status separately qualifies closed, uncertain
// and checkpoint-blocked state, including when Available remains true.
type LossSnapshot struct {
	Status                                             Status
	SourceNodeID, ProducerSessionID                    string
	Durable                                            bool // Actual persistent sender-spool owner, independent of receiver profile.
	Available                                          bool
	IdentitySet, Homogeneous                           bool
	LastEventSequence, LastBatchSequence               uint64
	RetiredBatchSequence, OfferedBatchSequence         uint64
	LossOfferedBatchSequence                           uint64
	Pending, Retained                                  []LossKindSnapshot
	PendingMetadataUnits, PendingMetadataBytes         int
	PendingMetadataUnitLimit, PendingMetadataByteLimit int
	PendingMetadataCapacityFull                        bool
	Saturated                                          bool
}

// LossMetadataSnapshot observes current metadata without I/O, expiration,
// cleanup, carrier creation, or payload cloning. Pending covers unbatched loss;
// Retained covers carrier observations. Neither is a cumulative counter.
func (s *Spool) LossMetadataSnapshot() LossSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := LossSnapshot{
		Status:      Status{LogicalBytes: s.bytes, PhysicalBytes: s.physicalBytes, PendingRecords: len(s.records), PendingLosses: len(s.pendingLosses), DurabilityUncertain: s.uncertain, CheckpointRequired: s.checkpointRequired, Closed: s.closed},
		Durable:     s.config.Directory != "",
		Available:   !s.diagnosticUnavailable,
		IdentitySet: s.identitySet, Homogeneous: s.homogeneous,
		LastEventSequence: s.lastEventSequence, LastBatchSequence: s.lastBatchSequence,
		RetiredBatchSequence: s.retiredBatchSequence, OfferedBatchSequence: s.offeredBatchSequence,
		LossOfferedBatchSequence: s.lossOfferedBatchSequence,
		SourceNodeID:             s.singleSource, ProducerSessionID: s.singleProducer,
		PendingMetadataUnits:     lossSplitUnits(s.pendingLosses),
		PendingMetadataBytes:     proto.Size(&eventsv1.EventBatchStats{Losses: s.pendingLosses}),
		PendingMetadataUnitLimit: s.config.pendingLossLimit,
		PendingMetadataByteLimit: s.config.pendingLossBytesLimit,
	}
	if s.cleanupErr != nil {
		out.Status.CleanupError = s.cleanupErr.Error()
	}
	out.PendingMetadataCapacityFull = out.PendingMetadataUnits >= out.PendingMetadataUnitLimit || out.PendingMetadataBytes >= out.PendingMetadataByteLimit
	pending, retained := map[eventsv1.LossKind]*LossKindSnapshot{}, map[eventsv1.LossKind]*LossKindSnapshot{}
	addLossMetadata(pending, s.pendingLosses)
	for _, r := range s.records {
		addLossMetadata(retained, r.batch.GetStats().GetLosses())
	}
	out.Pending = sortedLossMetadata(pending)
	out.Retained = sortedLossMetadata(retained)
	for _, group := range out.Pending {
		out.Saturated = out.Saturated || group.Saturated
	}
	for _, group := range out.Retained {
		out.Saturated = out.Saturated || group.Saturated
	}
	return out
}

func addLossMetadata(groups map[eventsv1.LossKind]*LossKindSnapshot, losses []*eventsv1.EventLoss) {
	for _, loss := range losses {
		if loss == nil {
			continue
		}
		group := groups[loss.Kind]
		if group == nil {
			group = &LossKindSnapshot{Kind: loss.Kind}
			groups[loss.Kind] = group
		}
		// Stored losses are validated and normalized before publication. Each loss's
		// ranges are disjoint; normalization has already merged the pending union.
		exact := rangedCount(loss.GetEventSequenceRanges())
		addLossMetadataCount(&group.ExactEvents, exact, &group.Saturated)
		addLossMetadataCount(&group.CountOnly, loss.GetCount()-exact, &group.Saturated)
		addLossMetadataCount(&group.RangeUnits, uint64(len(loss.GetEventSequenceRanges())), &group.Saturated)
	}
}

// SummarizeLosses reads validated loss metadata without changing or normalizing
// it. ExactEvents counts the supplied range observations; callers may call it
// unique coverage only when their input has already been union-normalized.
// CountOnly is the count above each loss's exact range cardinality. The caller
// must hold the lock protecting losses. The result never aliases the input.
func SummarizeLosses(losses []*eventsv1.EventLoss) ([]LossKindSnapshot, bool) {
	groups := map[eventsv1.LossKind]*LossKindSnapshot{}
	addLossMetadata(groups, losses)
	out := sortedLossMetadata(groups)
	var saturated bool
	for _, group := range out {
		saturated = saturated || group.Saturated
	}
	return out, saturated
}

func addLossMetadataCount(target *uint64, count uint64, saturated *bool) {
	if count > ^uint64(0)-*target {
		*target = ^uint64(0)
		*saturated = true
		return
	}
	*target += count
}
func sortedLossMetadata(groups map[eventsv1.LossKind]*LossKindSnapshot) []LossKindSnapshot {
	out := make([]LossKindSnapshot, 0, len(groups))
	for _, group := range groups {
		out = append(out, *group)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}
