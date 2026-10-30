package pcaptypes

import (
	"fmt"
)

const (
	// DefaultPcapSnapshotLen is the hunter/tap request for complete jumbo and encapsulated packets.
	DefaultPcapSnapshotLen = 262144
	// DefaultLiveSnapshotLen preserves the default for shared sniff/watch callers.
	DefaultLiveSnapshotLen = 65535
	// MaxPcapSnapshotLen bounds explicitly requested capture lengths.
	MaxPcapSnapshotLen = 1048576
)

// ValidateSnaplen validates an explicit byte count, without omission sentinels.
func ValidateSnaplen(value int) error {
	if value < 1 || value > MaxPcapSnapshotLen {
		return fmt.Errorf("snaplen must be between 1 and %d bytes", MaxPcapSnapshotLen)
	}
	return nil
}

// SnaplenMismatchError reports a backend that activated a different byte limit.
// Values are numeric capture settings and safe to include in diagnostics.
type SnaplenMismatchError struct {
	Requested int
	Effective int
}

func (e *SnaplenMismatchError) Error() string {
	return fmt.Sprintf("capture backend does not support requested snaplen: requested %d, effective %d", e.Requested, e.Effective)
}
