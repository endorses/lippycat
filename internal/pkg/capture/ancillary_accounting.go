package capture

import (
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"math"
	"unsafe"
)

// AncillaryCaptureStampBytes sums fixed stamp descriptors and immutable scope
// text retained by recognized capture stamps. Each reference is charged even
// when its backing is shared. It excludes the ancillary array itself and unknown
// referents; it never allocates, mutates values or treats stamps as authority.
func AncillaryCaptureStampBytes(items []any) (uint64, bool) {
	var total uint64
	for _, item := range items {
		var size uint64
		switch stamp := item.(type) {
		case observationScopeStamp:
			text := stamp.scope.RetainedTextBytes()
			size = uint64(unsafe.Sizeof(stamp))
			if text < 0 || uint64(text) > math.MaxUint64-size {
				return 0, false
			}
			size += uint64(text)
		case fragmentOriginalStamp:
			size = uint64(unsafe.Sizeof(stamp)) + stamp.group.RetainedBytes()
		case originalRecordStamp:
			retained, ok := RetainedOriginalRecordSize(stamp.record)
			size = uint64(unsafe.Sizeof(stamp))
			if !ok || retained > math.MaxUint64-size {
				return 0, false
			}
			size += retained
		case packetview.StatusStamp:
			size = uint64(unsafe.Sizeof(stamp))
		case capturePolicyStamp:
			size = uint64(unsafe.Sizeof(stamp))
		case liveInterfaceIndex:
			size = uint64(unsafe.Sizeof(stamp))
		case liveTCPOriginalStamp:
			size = stamp.retainedBytes()
		case liveFragmentTCPOriginalStamp:
			size = stamp.retainedBytes()
		default:
			continue
		}
		if size > math.MaxUint64-total {
			return 0, false
		}
		total += size
	}
	return total, true
}
