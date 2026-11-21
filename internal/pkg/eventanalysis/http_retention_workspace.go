package eventanalysis

import (
	"fmt"
	"math"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	httpparser "github.com/endorses/lippycat/internal/pkg/http"
)

// HTTPFramingReservation is the conservative logical workspace reservation for
// one HTTP connection. Application-buffer capacity, capture marks, sequence
// ranges, source context, native reassembly pages and connection descriptors are
// separately charged by the caller's aggregate ledger. Dispatcher/file/transport
// custody and selector-owned allocations have their own bounds. This is neither
// a heap estimate nor an RSS guarantee.
//
// The fixed workspace covers:
//   - the existing 1 MiB shared control envelope plus Control's fixed descriptor;
//   - two directional retained header/EOF projections plus one active ParseHead
//     workspace (runtime callbacks and parsing are serialized);
//   - HTTPToProto and MapHTTP descriptors, header maps and normalized text;
//   - three message-sized body representations (decoded chunk bytes, preview
//     string, protobuf byte copy), plus two message-sized temporary trailer/name
//     strings from ValidateTrailer's parseFieldLine. Chunk size conversion also
//     fits within that temporary allowance. The fixed/EOF paths use a subset.
//
// Body storage uses the existing full-message envelope even when the selector
// preview is disabled or smaller: accepted file analysis still receives content.
// Header maps are bounded by ParseHead's 100-field validation. Logical map slots
// use the same eight-word allowance as controlParseField; two table generations
// and eight spare slots are conservatively reserved for each projected map.
func HTTPFramingReservation(c HTTPConfig) (int, error) {
	// Do not call HTTPConfig.Validate here: aggregate validation can itself use
	// this function before constructing the runtime or allocating state.
	if c.MaxHeaderBytes <= 0 || c.MaxHeaderBytes > maxReassembledApplicationBytes || c.MaxBodySize < 0 || c.MaxBodySize > maxReassembledApplicationBytes || c.CaptureBody && c.MaxBodySize == 0 {
		return 0, fmt.Errorf("invalid HTTP framing workspace bounds")
	}
	header, ok := httpparser.HeaderWorkspaceReservation(c.MaxHeaderBytes)
	if !ok {
		return 0, fmt.Errorf("HTTP header workspace overflow")
	}
	const headers = 100
	const mapSlot = 8 * int(unsafe.Sizeof(uintptr(0)))
	const protoEntry = 2*int(unsafe.Sizeof("")) + mapSlot
	const eventEntry = int(unsafe.Sizeof("")) + int(unsafe.Sizeof([]string(nil))) + int(unsafe.Sizeof("")) + mapSlot
	projection := int(unsafe.Sizeof(data.HTTPMetadata{})) + int(unsafe.Sizeof(data.PacketMetadata{})) + int(unsafe.Sizeof(events.HTTPEvent{}))
	projection += 2 * (headers + 8) * (protoEntry + eventEntry)
	// Lowercased transport keys, event URI joining and address text. Three header
	// vectors dominate the two address strings even at a tiny explicit header cap
	// only after reserving their maximum textual IPv6 representations separately.
	projection += 2 * 45
	total := 0
	add := func(n int) bool {
		if n < 0 || n > math.MaxInt-total {
			return false
		}
		total += n
		return true
	}
	multiply := func(n, count int) bool { return n >= 0 && count >= 0 && n <= math.MaxInt/count && add(n*count) }
	if !add(httpparser.ControlDescriptorBytes()) || !multiply(maxReassembledApplicationBytes, 6) || !multiply(header, 3) || !multiply(c.MaxHeaderBytes, 3) || !add(projection) {
		return 0, fmt.Errorf("HTTP framing workspace overflow")
	}
	return total, nil
}

// Generic HTTP recognition acquires the same conservative bidirectional
// workspace as a dedicated HTTP connection, using its existing header/message
// bounds. It shares the generic ledger with other protocols and queued pages;
// unrelated connections acquire no HTTP claim. Dedicated HTTP already reserves
// this workspace at native connection admission and must not charge it twice.
func (s *applicationStream) reserveHTTPWorkspace() bool {
	owner := s.httpOwner()
	b := owner.runtime.reassemblyRetention
	if b == nil || owner.retainedHTTPWorkspace != 0 {
		return true
	}
	n, err := HTTPFramingReservation(HTTPConfig{MaxHeaderBytes: owner.runtime.httpHeaderLimit()})
	if err != nil {
		return b.reject("workspace")
	}
	if !b.reserve(uint64(n), "workspace") {
		return false
	}
	owner.retainedHTTPWorkspace = uint64(n)
	return true
}

// Release only after both directions and their control authority are detached.
// Normal completion keeps this claim through synchronous EOF projections.
func (s *applicationStream) releaseHTTPWorkspace() {
	n := s.retainedHTTPWorkspace
	s.retainedHTTPWorkspace = 0
	s.runtime.reassemblyRetention.release(n)
}
