package capture

import (
	"math"
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/packetview"
)

// RetainedAncillarySize validates the closed set of ancillary values that can
// be retained without borrowing mutable unknown referents. It includes exact
// array backing, boxed value descriptors and immutable text. Unknown structs,
// pointers, maps, slices and named application types are refused.
func RetainedAncillarySize(items []any) (uint64, bool) {
	const slot = uint64(unsafe.Sizeof(any(nil)))
	if uint64(len(items)) > math.MaxUint64/slot {
		return 0, false
	}
	total := uint64(len(items)) * slot
	for _, item := range items {
		var n uint64
		switch value := item.(type) {
		case nil:
		case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, uintptr, float32, float64, complex64, complex128:
			// The largest immutable scalar bounds the boxed representation on every
			// supported architecture; unused capacity is conservative accounting.
			n = uint64(unsafe.Sizeof(complex128(0)))
		case string:
			n = uint64(unsafe.Sizeof(value)) + uint64(len(value))
		case observationScopeStamp:
			text := value.scope.RetainedTextBytes()
			if text < 0 {
				return 0, false
			}
			n = uint64(unsafe.Sizeof(value)) + uint64(text)
		case packetview.StatusStamp:
			n = uint64(unsafe.Sizeof(value))
		case fragmentOriginalStamp:
			n = uint64(unsafe.Sizeof(value)) + value.group.RetainedBytes()
		case originalRecordStamp:
			retained, valid := RetainedOriginalRecordSize(value.record)
			if !valid || retained > math.MaxUint64-uint64(unsafe.Sizeof(value)) {
				return 0, false
			}
			n = uint64(unsafe.Sizeof(value)) + retained
		case espEncapsulationStamp:
			text := value.prefix.RetainedTextBytes()
			if text < 0 {
				return 0, false
			}
			n = uint64(unsafe.Sizeof(value)) + uint64(text)
		case capturePolicyStamp:
			n = uint64(unsafe.Sizeof(value))
		case liveInterfaceIndex:
			n = uint64(unsafe.Sizeof(value))
		case liveTCPOriginalStamp:
			n = value.retainedBytes()
		case liveFragmentTCPOriginalStamp:
			n = value.retainedBytes()
		default:
			return 0, false
		}
		if n > math.MaxUint64-total {
			return 0, false
		}
		total += n
	}
	return total, true
}

// CloneRetainedAncillary validates before allocating and detaches the exact
// array and string backing. Recognized capture stamps contain immutable facts;
// their shared text remains conservatively charged by RetainedAncillarySize.
func CloneRetainedAncillary(items []any) ([]any, bool) {
	if _, ok := RetainedAncillarySize(items); !ok {
		return nil, false
	}
	if items == nil {
		return nil, true
	}
	result := make([]any, len(items))
	for i, item := range items {
		if text, ok := item.(string); ok {
			result[i] = strings.Clone(text)
		} else if stamp, ok := item.(originalRecordStamp); ok {
			record, err := CloneOriginalRecord(stamp.record)
			if err != nil {
				return nil, false
			}
			result[i] = originalRecordStamp{record: record}
		} else {
			result[i] = item
		}
	}
	return result, true
}
