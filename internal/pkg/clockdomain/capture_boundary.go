package clockdomain

import "time"

// CaptureBoundary identifies a joined live source. Generation orders reopens
// independently of the wall timestamp used by legacy unstamped originals.
type CaptureBoundary struct {
	Generation   uint64
	At           time.Time
	Epoch        string
	RequireEpoch bool
}

// Allows checks the physical origin when present. A wall-clock rollback makes
// the ordering of unstamped originals ambiguous across the capture gap.
func (b CaptureBoundary) Allows(epoch string, at time.Time, known bool) bool {
	if b.Generation != 0 {
		if epoch != "" {
			return known && epoch == b.Epoch
		}
		if b.RequireEpoch {
			return false
		}
	}
	return b.At.IsZero() || known && at.After(b.At)
}

// CompleteActivation records a ready source without treating its activation as
// a second gap. A late snapshot cannot clear an epoch already observed.
func (b *CaptureBoundary) CompleteActivation(next CaptureBoundary) {
	if b.Generation == next.Generation && b.Epoch == "" {
		b.Epoch = next.Epoch
	}
}
