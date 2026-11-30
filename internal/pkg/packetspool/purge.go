package packetspool

import (
	"errors"
	"math"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
)

// PurgeForIdentity replaces all currently retained payload with exact "purged"
// loss coverage and a fresh operator block in one durable checkpoint. It does
// not acknowledge custody, allocate sequences, or change producer retirement.
// The caller must quiesce production and hold exclusive administrative ownership
// of the store; this method neither stops workers nor authenticates an operator.
//
// Identity, access and the assigned frontier are compared before any mutation or
// storage availability check. A current request closes local payload admission
// even if preparation or publication fails. Uncertain publication deletes no
// records and requires reopening; committed cleanup failures can be retried with
// MaintainRetention without counting the same records as lost again.
func (s *Spool) PurgeForIdentity(expected Identity, expectedAccess destinationaccess.State, targetLastSequence uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if expected != s.state.Identity {
		return ErrIdentity
	}
	if expectedAccess != s.destinationAccess() || targetLastSequence != s.state.LastSequence {
		return destinationaccess.ErrStateChanged
	}
	if err := s.available(); err != nil {
		return err
	}
	s.destinationBlockRequested, s.destinationBlockUncommitted = true, true
	access, err := s.destinationAccess().Block(destinationaccess.ReasonOperatorBlock)
	if err != nil {
		return err
	}
	next := cloneState(s.state)
	if len(next.Records) != 0 {
		if uint64(len(next.Records)) > math.MaxUint64-next.LossVersion {
			return errors.New("packet spool loss version exhausted")
		}
		next.Losses = purgeLosses(s.state)
		if len(next.Losses) > s.config.MaxLossRanges {
			return ErrLossCapacity
		}
		for _, r := range next.Records {
			if err := next.recordProductLoss("purged", r.products); err != nil {
				return err
			}
		}
		next.LossVersion += uint64(len(next.Records))
		next.Records = nil
	}
	next.DestinationAccess = &access
	old := s.state
	err = s.commitMetadata(next, "purge packet spool")
	if s.state.DestinationAccess == nil || *s.state.DestinationAccess != access {
		return err
	}
	s.destinationBlockUncommitted = false
	s.retired(old, next)
	return errors.Join(err, s.cleanup())
}

// purgeLosses merges the two already ordered, disjoint custody collections.
// Capacity is checked only after normalization: filling a retained hole between
// adjacent purged ranges can reduce the final number of ranges.
func purgeLosses(current state) []LossRange {
	losses := make([]LossRange, 0, len(current.Losses)+len(current.Records))
	appendLoss := func(loss LossRange) {
		if len(losses) != 0 {
			previous := &losses[len(losses)-1]
			if previous.Last != math.MaxUint64 && previous.Last+1 == loss.First && previous.Reason == loss.Reason && previous.Confirmed == loss.Confirmed {
				previous.Last = loss.Last
				return
			}
		}
		losses = append(losses, loss)
	}
	i, j := 0, 0
	for i < len(current.Records) || j < len(current.Losses) {
		if j == len(current.Losses) || i < len(current.Records) && current.Records[i].Sequence < current.Losses[j].First {
			sequence := current.Records[i].Sequence
			appendLoss(LossRange{First: sequence, Last: sequence, Reason: "purged"})
			i++
		} else {
			appendLoss(current.Losses[j])
			j++
		}
	}
	return losses
}
