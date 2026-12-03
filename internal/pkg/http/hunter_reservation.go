//go:build cli || hunter || tap || all

package http

import (
	"fmt"
	"math"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/types"
)

// HunterFramingReservation preflights the logical control/parser envelope before
// native workers start. Copied SG bytes, retained originals, completed metadata
// and selection proofs have separate live reservations. This is bounded logical
// accounting, not Go allocator, stack, decoder or RSS accounting.
func HunterFramingReservation(c HTTPStreamFactoryConfig) (int, error) {
	if c.MaxHeaderBytes <= 0 || c.MaxBodySize < 0 {
		return 0, fmt.Errorf("invalid HTTP framing limits")
	}
	// Both readers may retain header scratch, a parsed header view, and field text
	// while the capture controller owns its independent aggregate envelope. Each
	// directional pump and buffered reader uses the existing 4096-byte scratch.
	total := DefaultMaxHeaderBytes + 2*(int(unsafe.Sizeof(HTTPStream{}))+int(unsafe.Sizeof(types.HTTPMetadata{}))+8192+108*8*int(unsafe.Sizeof(uintptr(0))))
	add := func(n, multiple int) bool {
		if n > (math.MaxInt-total)/multiple {
			return false
		}
		total += n * multiple
		return true
	}
	if !add(c.MaxHeaderBytes, 6) || c.CaptureBody && !add(c.MaxBodySize, 4) {
		return 0, fmt.Errorf("HTTP framing reservation overflow")
	}
	return total, nil
}
