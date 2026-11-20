package eventspool

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
)

// PurgeForPolicy retires all currently retained batches into exact pending loss
// coverage and commits a fresh operator block in the same durable mutation.
// The caller must exclusively own and quiesce the spool's producers and senders;
// this method does not stop runtime workers or authorize receiver custody.
// CompletionSnapshot supplies the access state and batch frontier for the CAS.
func (s *Spool) PurgeForPolicy(expected SessionPolicy, expectedAccess destinationaccess.State, targetLastBatchSequence uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessionPolicy == nil || s.sessionPolicy.Version != 2 {
		return ErrDestinationBinding
	}
	// Compare ownership before storage health: a stale administrator cannot
	// fault a replacement owner or mutate its local admission latch.
	if *s.sessionPolicy != expected || s.destinationAccess() != expectedAccess || s.lastBatchSequence != targetLastBatchSequence {
		return destinationaccess.ErrStateChanged
	}
	if err := s.mutable(); err != nil {
		return err
	}
	if err := s.checkAdministrationOwnership(); err != nil {
		return err
	}
	s.destinationBlockRequested, s.destinationBlockUncommitted = true, true
	s.notifyDestinationAccessChanged()
	access, err := s.destinationAccess().Block(destinationaccess.ReasonOperatorBlock)
	if err != nil {
		return fmt.Errorf("purge event spool: block destination: %w", err)
	}
	tx := transaction{
		Generation: s.generation, Sequence: s.txSequence + 1,
		PendingLosses: cloneLosses(s.pendingLosses), DestinationAccess: &access,
		RetiredBatchSequence: s.lastBatchSequence,
	}
	for _, r := range s.records {
		tx.PendingLosses = append(tx.PendingLosses, lossesForBatch(r.batch)...)
		tx.Remove = append(tx.Remove, r.name)
	}
	// Normalize the complete union before enforcing metadata capacity. Exact
	// coverage repeated in different carriers is not a newly incurred loss.
	tx.PendingLosses, err = normalizeLossesChecked(tx.PendingLosses)
	if err != nil {
		return fmt.Errorf("purge event spool: preserve exact loss coverage: %w", err)
	}
	if err := validatePendingLossCapacity(tx.PendingLosses, s.config.pendingLossLimit, s.config.pendingLossBytesLimit); err != nil {
		return fmt.Errorf("purge event spool: %w", err)
	}
	if err := validateRetainedLosses(tx.PendingLosses, expected.SourceNodeID, expected.ProducerSessionID); err != nil {
		return fmt.Errorf("purge event spool: %w", err)
	}
	before := s.commitCount
	err = s.commit(tx)
	if s.commitCount > before && !s.uncertain {
		s.destinationBlockUncommitted = false
	}
	if err != nil {
		// commit preserves files while publication is uncertain, and handles
		// cleanup registration itself after a known committed maintenance error.
		return err
	}
	return s.retryCleanup(tx.Remove)
}
