//go:build hunter || tap || all

package email

import "math"

// EmailTCPAbortStats counts the first abort reason of each buffer session.
// Counts persist for the store lifetime after sessions retire. Fixed fields
// prevent caller-supplied reason text from becoming retained diagnostic labels.
// These are session counts, not packet losses or intentional nonmatches.
type EmailTCPAbortStats struct {
	PacketLimit          uint64 `json:"packet_limit"`
	QueueLimit           uint64 `json:"queue_limit"`
	MetadataLimit        uint64 `json:"metadata_limit"`
	SelectionLimit       uint64 `json:"selection_limit"`
	OwnershipLimit       uint64 `json:"ownership_limit"`
	WorkerLimit          uint64 `json:"worker_limit"`
	Integrity            uint64 `json:"integrity"`
	OwnershipInvalid     uint64 `json:"ownership_invalid"`
	SelectionInvalid     uint64 `json:"selection_invalid"`
	TransactionBoundary  uint64 `json:"transaction_boundary"`
	ParserEnd            uint64 `json:"parser_end"`
	SessionExpired       uint64 `json:"session_expired"`
	StoreClosed          uint64 `json:"store_closed"`
	ForwarderUnavailable uint64 `json:"forwarder_unavailable"`
	Other                uint64 `json:"other"`
	// Saturated is sticky once an increment cannot be represented.
	Saturated bool `json:"saturated"`
}

// record runs with the buffer store mutex held and allocates nothing.
func (s *EmailTCPAbortStats) record(reason string) {
	var count *uint64
	switch reason {
	case "packet_limit":
		count = &s.PacketLimit
	case "queue_limit":
		count = &s.QueueLimit
	case "metadata_limit":
		count = &s.MetadataLimit
	case "selection_limit":
		count = &s.SelectionLimit
	case "ownership_limit":
		count = &s.OwnershipLimit
	case "worker_limit":
		count = &s.WorkerLimit
	case "integrity":
		count = &s.Integrity
	case "ownership_invalid":
		count = &s.OwnershipInvalid
	case "selection_invalid":
		count = &s.SelectionInvalid
	case "transaction_boundary":
		count = &s.TransactionBoundary
	case "parser_end":
		count = &s.ParserEnd
	case "session_expired":
		count = &s.SessionExpired
	case "store_closed":
		count = &s.StoreClosed
	case "forwarder_unavailable":
		count = &s.ForwarderUnavailable
	default:
		count = &s.Other
	}
	if *count == math.MaxUint64 {
		s.Saturated = true
		return
	}
	*count++
}
