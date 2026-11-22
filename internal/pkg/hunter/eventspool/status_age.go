package eventspool

import "time"

// OldestAgeState qualifies elapsed age of the active logical record set only.
// Physical orphan files and unbatched loss metadata have no record age here.
type OldestAgeState string

const (
	OldestAgeUnavailable     OldestAgeState = "unavailable"
	OldestAgeEmpty           OldestAgeState = "empty"
	OldestAgeKnown           OldestAgeState = "known"
	OldestAgeRestoredUnknown OldestAgeState = "restored_unknown"
)

// recordElapsedOrigin runs only after an addition's logical commit. An uncertain
// candidate checkpoint cannot establish a known origin. No timestamp is serialized.
func (s *Spool) recordElapsedOrigin(name string) {
	if s.elapsedSetUncertain {
		return
	}
	for i := len(s.records) - 1; i >= 0; i-- {
		if s.records[i].name == name {
			s.records[i].elapsedOrigin = s.config.ElapsedClock()
			s.records[i].elapsedOriginKnown = true
			return
		}
	}
}

func (s *Spool) statusLocked() Status {
	st := Status{RetentionAvailable: !s.diagnosticUnavailable && !s.elapsedSetUncertain && s.config.ElapsedClock != nil, DestinationAccess: s.destinationAccess(), DestinationAccessPresent: s.destinationAccessState != nil, DestinationAccessPending: s.destinationBlockUncommitted, LogicalBytes: s.bytes, PhysicalBytes: s.physicalBytes, PendingRecords: len(s.records), PendingLosses: len(s.pendingLosses), DurabilityUncertain: s.uncertain, CheckpointRequired: s.checkpointRequired, Closed: s.closed, OldestAgeState: OldestAgeUnavailable}
	if s.cleanupErr != nil {
		st.CleanupError = s.cleanupErr.Error()
	}
	if !st.RetentionAvailable {
		return st
	}
	if len(s.records) == 0 {
		st.OldestAgeState = OldestAgeEmpty
		return st
	}
	var oldest time.Time
	for _, r := range s.records {
		if !r.elapsedOriginKnown {
			st.OldestAgeState = OldestAgeRestoredUnknown
			return st
		}
		if r.elapsedOrigin.IsZero() {
			return st
		}
		if oldest.IsZero() || r.elapsedOrigin.Before(oldest) {
			oldest = r.elapsedOrigin
		}
	}
	now := s.config.ElapsedClock()
	if now.IsZero() || now.Before(oldest) {
		return st
	}
	st.OldestAgeState, st.OldestAge = OldestAgeKnown, now.Sub(oldest)
	return st
}
