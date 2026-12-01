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

// PrepareFragmentOriginals commits both required storage profiles together. It
// leaves existing payloads and receipts intact and does not select a stream
// capability. A prepared store cannot downgrade, even after retirement.
func (s *Store) PrepareFragmentOriginals(version uint32) (resultErr error) {
	outcome := securestore.NotCommitted
	defer func() {
		if resultErr != nil {
			resultErr = &securestore.CommitError{Op: "prepare raw custody fragment originals", Outcome: outcome, Err: resultErr}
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
	if version == s.state.FragmentOriginalsVersion {
		return nil
	}
	if version != packetwire.FragmentOriginalsVersion {
		return packetwire.ErrFragmentOriginalsUnsupported
	}
	next := s.clone()
	next.Version = max(next.Version, fragmentCustodyFormat)
	next.OfflineProvenanceVersion = packetwire.OfflineProvenanceVersion
	next.FragmentOriginalsVersion = version
	outcome, resultErr = s.commitOutcome(next)
	return resultErr
}

// FragmentOriginalsVersion reports the committed storage capability. A faulted
// store still cannot admit data, regardless of this informational value.
func (s *Store) FragmentOriginalsVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.FragmentOriginalsVersion
}

// PrepareLiveFragmentOriginals commits the independent live fragment storage
// capability without selecting a transport profile or changing receipt history.
func (s *Store) PrepareLiveFragmentOriginals(version uint32) (resultErr error) {
	outcome := securestore.NotCommitted
	defer func() {
		if resultErr != nil {
			resultErr = &securestore.CommitError{Op: "prepare raw custody live fragment originals", Outcome: outcome, Err: resultErr}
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
	if version == s.state.LiveFragmentOriginalsVersion {
		return nil
	}
	if version != packetwire.LiveFragmentOriginalsVersion {
		return packetwire.ErrLiveFragmentOriginalsUnsupported
	}
	next := s.clone()
	next.Version = max(next.Version, liveFragmentCustodyFormat)
	next.LiveFragmentOriginalsVersion = version
	outcome, resultErr = s.commitOutcome(next)
	return resultErr
}

// LiveFragmentOriginalsVersion returns the committed storage capability.
func (s *Store) LiveFragmentOriginalsVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.LiveFragmentOriginalsVersion
}

// PrepareOfflineTCPOriginals durably prepares original TCP SIP record custody
// together with the required file provenance. A prepared v2 store can still
// accept v1 records. Existing receipts and payload bytes remain unchanged.
func (s *Store) PrepareOfflineTCPOriginals(version uint32) (resultErr error) {
	outcome := securestore.NotCommitted
	defer func() {
		if resultErr != nil {
			resultErr = &securestore.CommitError{Op: "prepare raw custody TCP SIP originals", Outcome: outcome, Err: resultErr}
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
	if version == s.state.OfflineTCPOriginalsVersion {
		return nil
	}
	if !packetwire.SupportsBestEffortOfflineTCPOriginalsVersion(version) {
		return packetwire.ErrOfflineTCPOriginalsUnsupported
	}
	if version < s.state.OfflineTCPOriginalsVersion {
		return nil
	}
	format := offlineTCPCustodyFormat
	if version == packetwire.OfflineTCPFragmentOriginalsVersion {
		format = offlineTCPFragmentCustodyFormat
	}
	next := s.clone()
	next.Version = max(next.Version, format)
	next.OfflineProvenanceVersion = packetwire.OfflineProvenanceVersion
	next.OfflineTCPOriginalsVersion = version
	outcome, resultErr = s.commitOutcome(next)
	return resultErr
}

// OfflineTCPOriginalsVersion returns the maximum committed storage version.
func (s *Store) OfflineTCPOriginalsVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.OfflineTCPOriginalsVersion
}

// PrepareLiveTCPOriginals durably enables retention of live TCP SIP records.
// Preparation changes neither the stored receipt history nor stream selection.
func (s *Store) PrepareLiveTCPOriginals(version uint32) (resultErr error) {
	outcome := securestore.NotCommitted
	defer func() {
		if resultErr != nil {
			resultErr = &securestore.CommitError{Op: "prepare raw custody live TCP SIP originals", Outcome: outcome, Err: resultErr}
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
	if version == s.state.LiveTCPOriginalsVersion {
		return nil
	}
	if !packetwire.SupportsBestEffortLiveTCPOriginalsVersion(version) {
		return packetwire.ErrLiveTCPOriginalsUnsupported
	}
	if version < s.state.LiveTCPOriginalsVersion {
		return nil
	}
	format := liveTCPCustodyFormat
	if version == packetwire.LiveTCPFragmentOriginalsVersion {
		format = liveTCPFragmentCustodyFormat
	}
	next := s.clone()
	next.Version = max(next.Version, format)
	next.LiveTCPOriginalsVersion = version
	outcome, resultErr = s.commitOutcome(next)
	return resultErr
}

// LiveTCPOriginalsVersion returns the maximum committed storage version.
func (s *Store) LiveTCPOriginalsVersion() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state.LiveTCPOriginalsVersion
}
