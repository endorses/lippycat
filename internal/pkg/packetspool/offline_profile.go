package packetspool

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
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
	next.Version, next.OfflineProvenanceVersion = max(next.Version, offlineProvenanceCheckpointVersion), version
	return s.commitMetadata(next, "prepare packet spool offline provenance")
}

// PrepareFragmentOriginals durably enables retention of exact file fragment
// groups and their offline provenance in one checkpoint. It changes no
// transport capability, identity, record encoding or receipt history.
func (s *Spool) PrepareFragmentOriginals(version uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.available(); err != nil {
		return err
	}
	if version == s.state.FragmentOriginalsVersion {
		return nil
	}
	if version != packetwire.FragmentOriginalsVersion {
		return packetwire.ErrFragmentOriginalsUnsupported
	}
	next := cloneState(s.state)
	next.Version = fragmentOriginalsCheckpointVersion
	next.OfflineProvenanceVersion = packetwire.OfflineProvenanceVersion
	next.FragmentOriginalsVersion = version
	return s.commitMetadata(next, "prepare packet spool fragment originals")
}

// OfflineProvenanceVersion returns the last committed storage profile, not a
// transport advertisement or an authorization decision.
func (s *Spool) OfflineProvenanceVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.OfflineProvenanceVersion
}

// FragmentOriginalsVersion returns the last committed storage profile.
func (s *Spool) FragmentOriginalsVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.FragmentOriginalsVersion
}

func (s *Spool) validateOfflineBatch(batch *data.PacketBatch) error {
	return packetwire.ValidateDurableOfflineBatch(batch, s.state.OfflineProvenanceVersion, s.state.FragmentOriginalsVersion)
}

func (s *Spool) validateOfflineWire(raw []byte) error {
	return packetwire.ValidateDurableOfflineBatchWire(raw, s.state.OfflineProvenanceVersion, s.state.FragmentOriginalsVersion)
}

func (s *Spool) validateOfflineHeaders(batch *data.PacketBatch) error {
	return packetwire.ValidateDurableOfflineBatchHeaders(batch, s.state.OfflineProvenanceVersion, s.state.FragmentOriginalsVersion)
}
