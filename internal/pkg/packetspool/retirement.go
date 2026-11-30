package packetspool

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/internal/pkg/securestore"
)

// SealForRetirement durably freezes the exact joined producer frontier before
// the caller sends a retirement request. Pending payload and losses retain their
// ordinary delivery, expiry and acknowledgement paths. It does not authorize
// sending retirement before that tail has settled, or assert protocol EOF.
func (s *Spool) SealForRetirement(ctx context.Context, id Identity, targetLastSequence uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.retirementAvailable(); err != nil {
		return err
	}
	if id != s.state.Identity || targetLastSequence != s.state.LastSequence {
		return ErrIdentity
	}
	if s.state.RetirementRequested {
		return nil
	}
	next := cloneState(s.state)
	next.Version, next.RetirementRequested = max(next.Version, retirementCheckpointVersion), true
	return s.commitMetadata(next, "seal packet spool retirement")
}

// ConfirmRetirement persists a previously requested, fully settled retirement.
// The caller must first authenticate a canonical Retired receipt for this exact
// identity and expected state. This method performs no signature verification.
func (s *Spool) ConfirmRetirement(id Identity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.retirementAvailable(); err != nil {
		return err
	}
	if id != s.state.Identity {
		return ErrIdentity
	}
	if !s.state.RetirementRequested {
		return ErrRetirementPending
	}
	if len(s.state.Records) != 0 || len(s.state.Losses) != 0 || s.state.AckedSequence != s.state.LastSequence {
		return ErrEpochPending
	}
	if s.state.RetirementConfirmed {
		return nil
	}
	next := cloneState(s.state)
	next.RetirementConfirmed = true
	return s.commitMetadata(next, "confirm packet spool retirement")
}

func (s *Spool) retirementAvailable() error {
	if err := s.available(); err != nil {
		return err
	}
	if s.usage != nil {
		if usage := s.usage.Stats(); usage.Faulted || usage.Closed {
			return securestore.ErrUsageFault
		}
	}
	if s.cleanupErr != nil || len(s.orphans) != 0 {
		return errors.Join(ErrCleanup, s.cleanupErr)
	}
	return nil
}

func (s *Spool) commitMetadata(next state, op string) error {
	committed, err := s.commit(next)
	if err == nil {
		return nil
	}
	outcome := securestore.NotCommitted
	if committed {
		outcome = securestore.Committed
	} else if s.uncertain {
		outcome = securestore.Uncertain
	}
	return &securestore.CommitError{Outcome: outcome, Op: op, Err: err}
}
