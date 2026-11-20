package capture

import (
	"errors"
	"math"
)

// FragmentRejectionCounts counts rejected attempts, not unique datagrams or raw
// packets lost. Each counted rejection has one primary reason, selected by the
// reassembler's existing validation/admission order. Snapshots own these values;
// they contain no source labels or references to retained fragment state.
type FragmentRejectionCounts struct {
	Malformed             uint64 `json:"malformed"`
	OverlapConflict       uint64 `json:"overlap_conflict"`
	HeaderConflict        uint64 `json:"header_conflict"`
	TerminalConflict      uint64 `json:"terminal_conflict"`
	Invalidated           uint64 `json:"invalidated"`
	DatagramLimit         uint64 `json:"datagram_limit"`
	FragmentLimit         uint64 `json:"fragment_limit"`
	PayloadLimit          uint64 `json:"payload_limit"`
	DatagramFragmentLimit uint64 `json:"datagram_fragment_limit"`
	// Saturated is sticky for this owner and covers both RejectedFragments and
	// its reason counters. Once set, rejection counts are lower bounds.
	Saturated bool `json:"saturated"`
}

type fragmentRejectionReason uint8

const (
	fragmentMalformed fragmentRejectionReason = iota
	fragmentOverlapConflict
	fragmentHeaderConflict
	fragmentTerminalConflict
	fragmentInvalidated
	fragmentDatagramLimit
	fragmentFragmentLimit
	fragmentPayloadLimit
	fragmentDatagramFragmentLimit
)

type fragmentRejectionError struct {
	reason fragmentRejectionReason
	err    error
}

func (e *fragmentRejectionError) Error() string { return e.err.Error() }
func (e *fragmentRejectionError) Unwrap() error { return e.err }

func fragmentRejected(reason fragmentRejectionReason, err error) error {
	return &fragmentRejectionError{reason: reason, err: err}
}

func fragmentReason(err error) fragmentRejectionReason {
	var rejection *fragmentRejectionError
	if errors.As(err, &rejection) {
		return rejection.reason
	}
	return fragmentMalformed
}

func (c *FragmentRejectionCounts) counter(reason fragmentRejectionReason) *uint64 {
	switch reason {
	case fragmentOverlapConflict:
		return &c.OverlapConflict
	case fragmentHeaderConflict:
		return &c.HeaderConflict
	case fragmentTerminalConflict:
		return &c.TerminalConflict
	case fragmentInvalidated:
		return &c.Invalidated
	case fragmentDatagramLimit:
		return &c.DatagramLimit
	case fragmentFragmentLimit:
		return &c.FragmentLimit
	case fragmentPayloadLimit:
		return &c.PayloadLimit
	case fragmentDatagramFragmentLimit:
		return &c.DatagramFragmentLimit
	default:
		return &c.Malformed
	}
}

func addFragmentCounter(counter *uint64, n uint64, saturated *bool) {
	if n > math.MaxUint64-*counter {
		*counter = math.MaxUint64
		*saturated = true
		return
	}
	*counter += n
}

// Callers hold the existing reassembly owner lock; no separate counter owner or
// per-reason allocation is introduced.
func recordFragmentRejection(total *uint64, counts *FragmentRejectionCounts, reason fragmentRejectionReason) {
	addFragmentCounter(total, 1, &counts.Saturated)
	addFragmentCounter(counts.counter(reason), 1, &counts.Saturated)
}

func addFragmentRejections(total *uint64, counts *FragmentRejectionCounts, otherTotal uint64, other FragmentRejectionCounts) {
	counts.Saturated = counts.Saturated || other.Saturated
	addFragmentCounter(total, otherTotal, &counts.Saturated)
	for reason := fragmentMalformed; reason <= fragmentDatagramFragmentLimit; reason++ {
		addFragmentCounter(counts.counter(reason), *other.counter(reason), &counts.Saturated)
	}
}
