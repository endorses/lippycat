//go:build cli || hunter || processor || tap || tui || all

package http

import (
	"math"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/types"
)

// ControlDescriptorBytes is the fixed logical descriptor outside Control's
// RetainedBytes envelope. Runtime synchronization allocation is not heap/RSS
// accounting; the channel handle and mutex are included in this descriptor.
func ControlDescriptorBytes() int { return int(unsafe.Sizeof(Control{})) }

// HeaderWorkspaceReservation bounds one ParseHead's logical text, metadata,
// map-slot and intermediate descriptor workspace before parsing. It uses the
// same representation as controlParseBytes, with its maximum 100 fields rather
// than counting a particular header. The six text copies cover source strings,
// ASCII name normalization and simultaneously reachable duplicate-field joins.
// Content-Length uses strings.Cut and needs no comma-token descriptor array.
// Allocation overhead, unreachable garbage and runtime map implementation
// details are outside this logical known-metadata bound.
func HeaderWorkspaceReservation(maxHeaderBytes int) (int, bool) {
	const fields = 100
	fixed := int(unsafe.Sizeof(Head{})) + int(unsafe.Sizeof(types.HTTPMetadata{})) + 8*int(unsafe.Sizeof(controlParseField{}))
	descriptors := (fields + 1) * (int(unsafe.Sizeof(controlParseField{})) + int(unsafe.Sizeof([]byte(nil))))
	if maxHeaderBytes <= 0 || maxHeaderBytes > (math.MaxInt-fixed-descriptors)/6 {
		return 0, false
	}
	return fixed + descriptors + 6*maxHeaderBytes, true
}
