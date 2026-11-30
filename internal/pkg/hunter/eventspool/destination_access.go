package eventspool

import (
	"errors"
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

// WithProductionAdmission assigns a new event identity only while its complete
// session policy still owns this spool and destination access permits production.
// assign must only allocate identity in memory; it must not call the spool,
// dispatcher, or sinks. In particular, queue admission happens after this returns.
func (s *Spool) WithProductionAdmission(expected SessionPolicy, assign func()) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// A retired producer must not fault its replacement, even if the old spool
	// is closed or has since encountered a storage failure.
	if s.sessionPolicy == nil || *s.sessionPolicy != expected {
		return destinationaccess.ErrStateChanged
	}
	if err := s.mutable(); err != nil {
		return err
	}
	if s.destinationBlocked() {
		return ErrDestinationBlocked
	}
	if assign == nil {
		return errors.New("event production identity callback is required")
	}
	assign()
	return nil
}

// CheckSessionPolicy validates ownership and storage health in one snapshot.
// A stale connection must not report the replacement session's storage fault.
// A healthy block is allowed: authentication and custody control continue there.
func (s *Spool) CheckSessionPolicy(expected SessionPolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessionPolicy == nil || *s.sessionPolicy != expected {
		return destinationaccess.ErrStateChanged
	}
	return s.mutable()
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
	return s.blockDestination(reason)
}

// BlockDestinationForPolicy applies authenticated rejection only to the exact
// session that observed it. A retired connection cannot block its replacement.
func (s *Spool) BlockDestinationForPolicy(expected SessionPolicy, reason destinationaccess.Reason) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessionPolicy == nil || *s.sessionPolicy != expected {
		return destinationaccess.ErrStateChanged
	}
	return s.blockDestination(reason)
}

func (s *Spool) blockDestination(reason destinationaccess.Reason) error {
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
	if s.sessionPolicy == nil || s.sessionPolicy.Version != 2 {
		return ErrDestinationBinding
	}
	if *s.sessionPolicy != expectedPolicy {
		return destinationaccess.ErrStateChanged
	}
	// Stale authentication cannot turn a replacement owner's storage condition
	// into a new terminal fault for the retired producer.
	if err := s.mutable(); err != nil {
		return err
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
	return s.maintainRetentionLocked()
}

// MaintainRetentionForSession fences a forwarding client against reuse of its
// spool by a new producer. Check ownership before any cleanup or expiry.
func (s *Spool) MaintainRetentionForSession(source, session string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.identitySet || !s.singleSession(source, session) {
		return destinationaccess.ErrStateChanged
	}
	return s.maintainRetentionLocked()
}

func (s *Spool) maintainRetentionLocked() error {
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
