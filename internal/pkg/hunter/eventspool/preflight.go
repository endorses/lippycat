package eventspool

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
)

// PreflightDestination reads an existing spool's recoverable destination and
// access state without creating, locking, repairing, syncing or deleting files.
// The bool reports a persisted access extension. It does not acquire ownership;
// Open must still validate the state when it subsequently takes ownership.
func PreflightDestination(config Config) (destinationaccess.State, bool, error) {
	if err := validateExpectedDestination(config); err != nil {
		return destinationaccess.State{}, false, fmt.Errorf("preflight event spool: %w", err)
	}
	if config.Directory == "" {
		return destinationaccess.State{}, false, errors.New("preflight event spool: directory is required")
	}
	if config.MaxAge < 0 {
		return destinationaccess.State{}, false, errors.New("preflight event spool: MaxAge must be non-negative")
	}
	if config.Policy != "" && config.Policy != DropOldest && config.Policy != DropNew {
		return destinationaccess.State{}, false, fmt.Errorf("preflight event spool: invalid exhaustion policy %q", config.Policy)
	}
	if config.MaxRecordBytes == 0 {
		config.MaxRecordBytes = MaxRecordPayloadBytes
	}
	if config.MaxRecordBytes > MaxRecordPayloadBytes {
		return destinationaccess.State{}, false, fmt.Errorf("preflight event spool: maximum record payload %d exceeds transport-compatible limit %d", config.MaxRecordBytes, MaxRecordPayloadBytes)
	}
	if config.pendingLossLimit == 0 {
		config.pendingLossLimit = maxPendingLossUnits
	}
	if config.pendingLossBytesLimit == 0 {
		config.pendingLossBytesLimit = maxPendingLossBytes
	}
	info, err := os.Lstat(config.Directory)
	if err != nil {
		return destinationaccess.State{}, false, fmt.Errorf("preflight event spool directory: %w", err)
	}
	if !info.IsDir() {
		return destinationaccess.State{}, false, errors.New("preflight event spool: existing directory must not be a symlink or non-directory")
	}
	s := &Spool{config: config}
	m, err := readManifest(filepath.Join(config.Directory, manifestFileName))
	if errors.Is(err, os.ErrNotExist) {
		if err := s.preflightLegacyDestination(); err != nil {
			return destinationaccess.State{}, false, err
		}
		return destinationaccess.Default(), false, nil
	}
	if err != nil {
		return destinationaccess.State{}, false, err
	}
	resolved, _, err := s.resolveJournal(m)
	if err != nil {
		return destinationaccess.State{}, false, err
	}
	if err := s.validateRecoveredDestination(resolved.SessionPolicy, len(resolved.Records), len(resolved.PendingLosses)); err != nil {
		return destinationaccess.State{}, false, err
	}
	if err := s.loadManifest(resolved); err != nil {
		return destinationaccess.State{}, false, err
	}
	return s.destinationAccess(), s.destinationAccessState != nil, nil
}

func (s *Spool) preflightLegacyDestination() error {
	entries, err := os.ReadDir(s.config.Directory)
	if err != nil {
		return fmt.Errorf("preflight legacy event spool: read directory: %w", err)
	}
	if _, err := inspectLegacyJournal(entries, s.config.Directory); err != nil {
		return fmt.Errorf("preflight legacy event spool: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), recordExtension) {
			continue
		}
		r, err := readRecord(filepath.Join(s.config.Directory, entry.Name()), s.config.MaxRecordBytes)
		if err != nil {
			return err
		}
		if s.bytes > ^uint64(0)-r.size {
			return errors.New("preflight legacy event spool: byte overflow")
		}
		s.bytes += r.size
		s.records = append(s.records, r)
	}
	if err := validateUniqueRecords(s.records); err != nil {
		return fmt.Errorf("preflight legacy event spool: %w", err)
	}
	s.rebuildIndex()
	if !s.homogeneous && len(s.records) > 0 {
		return errors.New("preflight legacy event spool: records contain multiple producer sessions")
	}
	policy, err := readSessionPolicy(filepath.Join(s.config.Directory, policyFileName))
	if err == nil {
		if s.identitySet && (policy.SourceNodeID != s.singleSource || policy.ProducerSessionID != s.singleProducer) {
			return errors.New("preflight legacy event spool: policy identity does not match records")
		}
		s.sessionPolicy = &policy
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("preflight legacy event spool policy: %w", err)
	}
	return s.validateRecoveredDestination(s.sessionPolicy, len(s.records), 0)
}
