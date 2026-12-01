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
	next.Version = max(next.Version, fragmentOriginalsCheckpointVersion)
	next.OfflineProvenanceVersion = packetwire.OfflineProvenanceVersion
	next.FragmentOriginalsVersion = version
	return s.commitMetadata(next, "prepare packet spool fragment originals")
}

// PrepareLiveFragmentOriginals durably enables retention of live physical
// fragment groups without changing older records or selecting file profiles.
func (s *Spool) PrepareLiveFragmentOriginals(version uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.available(); err != nil {
		return err
	}
	if version == s.state.LiveFragmentOriginalsVersion {
		return nil
	}
	if version != packetwire.LiveFragmentOriginalsVersion {
		return packetwire.ErrLiveFragmentOriginalsUnsupported
	}
	next := cloneState(s.state)
	next.Version = max(next.Version, liveFragmentCheckpointVersion)
	next.LiveFragmentOriginalsVersion = version
	return s.commitMetadata(next, "prepare packet spool live fragment originals")
}

// PrepareOfflineTCPOriginals durably enables finite physical TCP SIP groups
// and their file provenance in the same checkpoint. The selected version is
// sticky. Fragmented TCP requires an unprepared spool with a pristine epoch.
func (s *Spool) PrepareOfflineTCPOriginals(version uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.available(); err != nil {
		return err
	}
	if version == s.state.OfflineTCPOriginalsVersion {
		return nil
	}
	if s.state.OfflineTCPOriginalsVersion != 0 || !packetwire.SupportsBestEffortOfflineTCPOriginalsVersion(version) {
		return packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	checkpoint := uint32(offlineTCPCheckpointVersion)
	if version == packetwire.OfflineTCPFragmentOriginalsVersion {
		if s.state.LastSequence != 0 || s.state.RetirementRequested {
			return packetwire.ErrOfflineTCPOriginalsUnsupported
		}
		checkpoint = offlineTCPFragmentCheckpointVersion
	}
	next := cloneState(s.state)
	next.Version = max(next.Version, checkpoint)
	next.OfflineProvenanceVersion = packetwire.OfflineProvenanceVersion
	next.OfflineTCPOriginalsVersion = version
	return s.commitMetadata(next, "prepare packet spool offline TCP originals")
}

// PrepareLiveTCPOriginals enables retention of live physical TCP SIP groups.
// The selected version persists across reopen and capture epoch rotation.
// Fragmented TCP requires an unprepared live profile with a pristine epoch.
func (s *Spool) PrepareLiveTCPOriginals(version uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.available(); err != nil {
		return err
	}
	if version == s.state.LiveTCPOriginalsVersion {
		return nil
	}
	if s.state.LiveTCPOriginalsVersion != 0 || !packetwire.SupportsBestEffortLiveTCPOriginalsVersion(version) {
		return packetwire.ErrLiveTCPOriginalsUnsupported
	}
	checkpoint := uint32(liveTCPCheckpointVersion)
	if version == packetwire.LiveTCPFragmentOriginalsVersion {
		if s.state.LastSequence != 0 || s.state.RetirementRequested {
			return packetwire.ErrLiveTCPOriginalsUnsupported
		}
		checkpoint = liveTCPFragmentCheckpointVersion
	}
	next := cloneState(s.state)
	next.Version = max(next.Version, checkpoint)
	next.LiveTCPOriginalsVersion = version
	return s.commitMetadata(next, "prepare packet spool live TCP originals")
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

// LiveFragmentOriginalsVersion returns the last committed storage profile.
func (s *Spool) LiveFragmentOriginalsVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.LiveFragmentOriginalsVersion
}

// OfflineTCPOriginalsVersion returns the last committed storage profile.
func (s *Spool) OfflineTCPOriginalsVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.OfflineTCPOriginalsVersion
}

// LiveTCPOriginalsVersion returns the last committed storage profile.
func (s *Spool) LiveTCPOriginalsVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.LiveTCPOriginalsVersion
}

func (s *Spool) validateProfileBatch(batch *data.PacketBatch) error {
	return packetwire.ValidateDurablePacketBatchWithOriginals(batch, s.state.OfflineProvenanceVersion, s.state.FragmentOriginalsVersion, s.state.LiveFragmentOriginalsVersion, s.state.OfflineTCPOriginalsVersion, s.state.LiveTCPOriginalsVersion)
}

func (s *Spool) validateProfileWire(raw []byte) error {
	return packetwire.ValidateDurablePacketBatchWireWithOriginals(raw, s.state.OfflineProvenanceVersion, s.state.FragmentOriginalsVersion, s.state.LiveFragmentOriginalsVersion, s.state.OfflineTCPOriginalsVersion, s.state.LiveTCPOriginalsVersion)
}

func (s *Spool) validateProfileHeaders(batch *data.PacketBatch) error {
	return packetwire.ValidateDurablePacketBatchHeadersWithOriginals(batch, s.state.OfflineProvenanceVersion, s.state.FragmentOriginalsVersion, s.state.LiveFragmentOriginalsVersion, s.state.OfflineTCPOriginalsVersion, s.state.LiveTCPOriginalsVersion)
}
