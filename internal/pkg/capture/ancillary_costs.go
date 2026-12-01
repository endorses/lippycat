package capture

import "math"

// RetainedAncillaryCosts separates physical packet payload in original-record
// stamps from their metadata. It uses the same closed-set validation as
// RetainedAncillarySize.
func RetainedAncillaryCosts(items []any) (payload, metadata uint64, valid bool) {
	total, ok := RetainedAncillarySize(items)
	if !ok {
		return 0, 0, false
	}
	for _, item := range items {
		var n uint64
		switch stamp := item.(type) {
		case fragmentOriginalStamp:
			n = uint64(len(stamp.group.Data()))
		case liveFragmentTCPOriginalStamp:
			n = uint64(len(stamp.group.Data()))
		case originalRecordStamp:
			n = uint64(len(stamp.record.Data()))
		default:
			continue
		}
		if n > math.MaxUint64-payload {
			return 0, 0, false
		}
		payload += n
	}
	if payload > total {
		return 0, 0, false
	}
	return payload, total - payload, true
}
