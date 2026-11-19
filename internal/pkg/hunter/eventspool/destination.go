package eventspool

import (
	"encoding/hex"
	"errors"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/eventdest"
)

func validDestinationID(id string) bool {
	return eventdest.ValidateDestination(id) == nil
}
func validAuthorityFingerprint(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func validateExpectedDestination(config Config) error {
	if config.DestinationID == "" && config.AuthoritySPKIFingerprint == "" {
		return nil
	}
	if !validDestinationID(config.DestinationID) || !validAuthorityFingerprint(config.AuthoritySPKIFingerprint) {
		return errors.New("expected event destination requires a bounded ID and lowercase SHA256 SPKI fingerprint")
	}
	return nil
}

// validateRecoveredDestination is a read-only gate before recovery can repair,
// sync, compact or collect any durable files. Legacy backlog remains available
// for explicit historical recovery, never silently assigned to a new receiver.
func (s *Spool) validateRecoveredDestination(policy *SessionPolicy, records, losses int) error {
	if policy != nil && policy.Version == 2 {
		if policy.DestinationID != s.config.DestinationID || policy.AuthoritySPKIFingerprint != s.config.AuthoritySPKIFingerprint {
			return ErrDestinationBinding
		}
		return nil
	}
	if s.config.DestinationID != "" && (records > 0 || losses > 0) {
		return ErrLegacyDestinationUnbound
	}
	return nil
}
func (s *Spool) storageVersion() uint32 {
	if s.sessionPolicy != nil && s.sessionPolicy.Version == 2 {
		return destinationManifestVersion
	}
	return manifestVersion
}
func validateStoragePolicy(version uint32, policy *SessionPolicy) error {
	if version != manifestVersion && version != destinationManifestVersion {
		return errors.New("unsupported event spool storage version")
	}
	if policy != nil {
		if err := validateSessionPolicy(*policy); err != nil {
			return err
		}
	}
	if version == destinationManifestVersion && (policy == nil || policy.Version != 2) || version == manifestVersion && policy != nil && policy.Version != 1 {
		return errors.New("event spool storage and destination policy versions disagree")
	}
	return nil
}
func (s *Spool) validateDestinationTransition(policy SessionPolicy) error {
	if s.config.DestinationID != "" && (policy.Version != 2 || policy.DestinationID != s.config.DestinationID || policy.AuthoritySPKIFingerprint != s.config.AuthoritySPKIFingerprint) {
		return ErrDestinationBinding
	}
	if policy.Version == 2 && s.config.DestinationID == "" {
		return ErrDestinationBinding
	}
	if s.sessionPolicy != nil && s.sessionPolicy.Version == 2 {
		if policy.Version != 2 || policy.DestinationID != s.sessionPolicy.DestinationID || policy.AuthoritySPKIFingerprint != s.sessionPolicy.AuthoritySPKIFingerprint {
			return ErrDestinationBinding
		}
	}
	if policy.Version == 2 && s.storageVersion() == manifestVersion && (len(s.records) > 0 || len(s.pendingLosses) > 0) {
		return ErrLegacyDestinationUnbound
	}
	return nil
}
