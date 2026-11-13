package packetreceipt

import (
	"errors"

	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/securestore"
)

// PrepareOfflineProvenance durably fences old readers before this store can
// publish offline sidecars. It changes neither receipt identity nor history.
// Accept never performs this transaction implicitly. A committed transaction
// may return an error; retrying the same preparation is idempotent.
func (s *Store) PrepareOfflineProvenance(version uint32) (resultErr error) {
	outcome := securestore.NotCommitted
	defer func() {
		if resultErr != nil {
			resultErr = &securestore.CommitError{Op: "prepare raw custody offline provenance", Outcome: outcome, Err: resultErr}
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.ready(); err != nil {
		if s.fault != nil {
			outcome = securestore.Uncertain
		}
		return err
	}
	if version > packetwire.OfflineProvenanceVersion {
		return errors.New("unsupported raw custody offline provenance version")
	}
	if version == s.state.OfflineProvenanceVersion {
		return nil
	}
	if version == 0 {
		return errors.New("raw custody offline provenance downgrade rejected")
	}
	next := s.clone()
	next.Version = max(next.Version, 2)
	next.OfflineProvenanceVersion = version
	outcome, resultErr = s.commitOutcome(next)
	return resultErr
}

// OfflineProvenanceVersion returns the committed format capability. A faulted
// store still cannot admit data, regardless of this informational value.
func (s *Store) OfflineProvenanceVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.OfflineProvenanceVersion
}
