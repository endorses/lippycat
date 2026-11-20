package eventspool

import (
	"fmt"

	eventsv1 "github.com/endorses/lippycat/api/gen/events/v1"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
)

func cloneAccess(access *destinationaccess.State) *destinationaccess.State {
	if access == nil {
		return nil
	}
	copyAccess := *access
	return &copyAccess
}

// destinationAccess is called with mu held. Legacy storage starts enabled;
// the first access mutation permanently upgrades the storage format.
func (s *Spool) destinationAccess() destinationaccess.State {
	if s.destinationAccessState == nil {
		return destinationaccess.Default()
	}
	return *s.destinationAccessState
}

func (s *Spool) destinationBlocked() bool {
	return s.destinationBlockRequested || s.destinationAccess().Mode == destinationaccess.Blocked
}

// DestinationAccessChanges returns a broadcast notification for the next access
// change. Obtain it before reading Status so concurrent changes cannot be missed.
func (s *Spool) DestinationAccessChanges() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.destinationAccessChanged == nil {
		s.destinationAccessChanged = make(chan struct{})
	}
	return s.destinationAccessChanged
}

func (s *Spool) notifyDestinationAccessChanged() {
	if s.destinationAccessChanged != nil {
		close(s.destinationAccessChanged)
		s.destinationAccessChanged = make(chan struct{})
	}
}

// BlockDestination preserves event custody and immediately closes ordinary
// admission. A failed publication requires the caller to stop production and
// recover; a delayed authentication result cannot clear an uncommitted block.
func (s *Spool) BlockDestination(reason destinationaccess.Reason) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.mutable(); err != nil {
		return err
	}
	if err := reason.Validate(); err != nil {
		return err
	}
	s.destinationBlockRequested, s.destinationBlockUncommitted = true, true
	s.notifyDestinationAccessChanged()
	access, err := s.destinationAccess().Block(reason)
	if err != nil {
		return err
	}
	before := s.commitCount
	err = s.commit(transaction{Generation: s.generation, Sequence: s.txSequence + 1, PendingLosses: cloneLosses(s.pendingLosses), DestinationAccess: &access})
	if s.commitCount > before {
		s.destinationBlockUncommitted = false
	}
	return err
}

// EnableDestinationAfterAuthentication requires the caller to authenticate
// current credentials to the same destination and receipt scope. Exact policy
// and block generation comparison reject stale connection callbacks.
func (s *Spool) EnableDestinationAfterAuthentication(expectedPolicy SessionPolicy, expectedState destinationaccess.State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.mutable(); err != nil {
		return err
	}
	if s.sessionPolicy == nil || s.sessionPolicy.Version != 2 {
		return ErrDestinationBinding
	}
	if *s.sessionPolicy != expectedPolicy {
		return destinationaccess.ErrStateChanged
	}
	if s.destinationBlockUncommitted {
		return destinationaccess.ErrStateChanged
	}
	access, err := s.destinationAccess().EnableAfterAuthentication(expectedState)
	if err != nil {
		return err
	}
	before := s.commitCount
	err = s.commit(transaction{Generation: s.generation, Sequence: s.txSequence + 1, PendingLosses: cloneLosses(s.pendingLosses), DestinationAccess: &access})
	if s.commitCount > before {
		s.destinationBlockRequested = false
		s.notifyDestinationAccessChanged()
	}
	return err
}

func isLossOnlyBatch(batch *eventsv1.ProtocolEventBatch) bool {
	return batch != nil && len(batch.GetEvents()) == 0 && len(batch.GetStats().GetLosses()) > 0
}

// MaintainRetention expires retained records without admitting new payload.
// Exact coverage is committed before any record is removed from disk. Its work
// is bounded by the retained set and configured loss metadata limits.
func (s *Spool) MaintainRetention() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.mutable(); err != nil {
		return err
	}
	s.retryKnownCleanup()
	now := s.config.Clock()
	tx := transaction{Generation: s.generation, Sequence: s.txSequence + 1, PendingLosses: cloneLosses(s.pendingLosses)}
	for _, r := range s.records {
		if !s.recordExpired(r, now) {
			continue
		}
		losses, err := mergeLossesChecked(tx.PendingLosses, lossesForBatch(r.batch))
		if err != nil {
			return fmt.Errorf("expire event spool records: preserve exact loss coverage: %w", err)
		}
		tx.PendingLosses = losses
		tx.Remove = append(tx.Remove, r.name)
		tx.RetiredBatchSequence = max(tx.RetiredBatchSequence, r.batch.GetBatchSequence())
	}
	if len(tx.Remove) == 0 {
		return nil
	}
	if err := validatePendingLossCapacity(tx.PendingLosses, s.config.pendingLossLimit, s.config.pendingLossBytesLimit); err != nil {
		return fmt.Errorf("expire event spool records: %w", err)
	}
	if err := validateRetainedLosses(tx.PendingLosses, s.singleSource, s.singleProducer); err != nil {
		return fmt.Errorf("expire event spool records: %w", err)
	}
	if err := s.commit(tx); err != nil {
		return err
	}
	return s.retryCleanup(tx.Remove)
}
