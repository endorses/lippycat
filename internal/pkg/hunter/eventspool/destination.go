package eventspool

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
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
	if s.destinationAccessState != nil {
		return accessManifestVersion
	}
	if s.sessionPolicy != nil && s.sessionPolicy.Version == 2 {
		return destinationManifestVersion
	}
	return manifestVersion
}
func validateStoragePolicy(version uint32, policy *SessionPolicy) error {
	if version != manifestVersion && version != destinationManifestVersion && version != accessManifestVersion {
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
	if policy.Version == 2 && (s.sessionPolicy == nil || s.sessionPolicy.Version != 2) && (len(s.records) > 0 || len(s.pendingLosses) > 0) {
		return ErrLegacyDestinationUnbound
	}
	return nil
}

func validateStorageState(version uint32, policy *SessionPolicy, access *destinationaccess.State) error {
	if err := validateStoragePolicy(version, policy); err != nil {
		return err
	}
	if version == accessManifestVersion {
		if access == nil {
			return errors.New("event spool access storage requires destination access state")
		}
		if err := access.Validate(); err != nil {
			return err
		}
	} else if access != nil {
		return errors.New("event spool destination access is hidden in legacy storage")
	}
	return nil
}

// decodeStorageMetadata gives the access-bearing format a closed grammar. Legacy
// formats retain their historical decoder but cannot hide an access extension.
func decodeStorageMetadata(payload []byte, target any) error {
	// Reject ambiguity before selecting a format. encoding/json otherwise takes
	// the last duplicate value, including case-fold aliases, which could erase a
	// persisted block or relabel a bound session during recovery.
	if err := validateStorageFieldNames(payload); err != nil {
		return err
	}
	var format struct {
		Version           uint32          `json:"version"`
		DestinationAccess json.RawMessage `json:"destination_access"`
	}
	if err := json.Unmarshal(payload, &format); err != nil {
		return err
	}
	if format.Version != accessManifestVersion {
		if format.DestinationAccess != nil {
			return errors.New("event spool destination access is hidden in legacy storage")
		}
		return json.Unmarshal(payload, target)
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		if err != nil {
			return err
		}
		return errors.New("event spool metadata has trailing JSON")
	}
	return nil
}

func validateStorageFieldNames(payload []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber() // Unknown legacy values need only valid JSON syntax, not float64 representability.
	var value func() error
	value = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, composite := token.(json.Delim)
		if !composite {
			return nil
		}
		switch delim {
		case '{':
			seen := make(map[string]struct{})
			for decoder.More() {
				token, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := token.(string)
				if !ok {
					return errors.New("invalid event spool metadata field")
				}
				// Struct decoding matches Unicode simple-fold equivalents. Use
				// the same equivalence, including escaped JSON field names.
				name = strings.Map(func(r rune) rune {
					minimum := r
					for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
						minimum = min(minimum, next)
					}
					return minimum
				}, name)
				if _, duplicate := seen[name]; duplicate {
					return errors.New("duplicate event spool metadata field")
				}
				seen[name] = struct{}{}
				if err := value(); err != nil {
					return err
				}
			}
		case '[':
			for decoder.More() {
				if err := value(); err != nil {
					return err
				}
			}
		default:
			return errors.New("invalid event spool metadata value")
		}
		_, err = decoder.Token()
		return err
	}
	if err := value(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err != nil {
			return err
		}
		return errors.New("event spool metadata has trailing JSON")
	}
	return nil
}
