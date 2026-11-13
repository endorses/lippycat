package packetspool

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/securestore"
)

// PrepareOfflineProvenance permanently fences older readers before internal
// admission of the selected provenance representation. It changes no capture
// identity, receipt binding or transport capability. Version 0 is a no-op on
// legacy stores; downgrades are refused.
// An uncertain publication freezes mutation until reopen. A committed error may
// have prepared the store; retrying the same version is idempotent.
func (s *Spool) PrepareOfflineProvenance(version uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.available(); err != nil {
		return err
	}
	if version == 0 && s.state.OfflineProvenanceVersion == 0 {
		return nil
	}
	if version != packetwire.OfflineProvenanceVersion {
		return packetwire.ErrOfflineProvenanceUnsupported
	}
	if s.state.OfflineProvenanceVersion == version {
		return nil
	}
	next := cloneState(s.state)
	next.Version, next.OfflineProvenanceVersion = max(next.Version, 3), version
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
	return &securestore.CommitError{Outcome: outcome, Op: "prepare packet spool offline provenance", Err: err}
}

// OfflineProvenanceVersion returns the last committed storage profile, not a
// transport advertisement or an authorization decision.
func (s *Spool) OfflineProvenanceVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.OfflineProvenanceVersion
}

func (s *Spool) validateOfflineBatch(batch *data.PacketBatch) error {
	return packetwire.ValidateOfflineProvenanceBatch(batch, s.state.OfflineProvenanceVersion)
}

func (s *Spool) validateOfflineWire(raw []byte) error {
	return packetwire.ValidateOfflineProvenanceBatchWire(raw, s.state.OfflineProvenanceVersion)
}

func (s *Spool) validateOfflineHeaders(batch *data.PacketBatch) error {
	return packetwire.ValidateOfflineProvenanceBatchHeaders(batch, s.state.OfflineProvenanceVersion)
}
