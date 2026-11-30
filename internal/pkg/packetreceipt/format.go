package packetreceipt

import "github.com/endorses/lippycat/internal/pkg/packetwire"

const (
	fragmentCustodyFormat     = 4
	liveFragmentCustodyFormat = 5
)

// v3 seals retirement requests until the local consumer joins its output work.
// v4 additionally fences older readers after physical fragment preparation.
// v5 independently prepares custody of live fragment originals.
func validCustodyFormat(version int, offline, fragments, liveFragments uint32) bool {
	if version < fragmentCustodyFormat && fragments != 0 || version < liveFragmentCustodyFormat && liveFragments != 0 {
		return false
	}
	switch version {
	case 1:
		return offline == 0
	case 2:
		return offline == packetwire.OfflineProvenanceVersion
	case 3:
		return offline <= packetwire.OfflineProvenanceVersion
	case fragmentCustodyFormat:
		return offline == packetwire.OfflineProvenanceVersion && fragments == packetwire.FragmentOriginalsVersion
	case liveFragmentCustodyFormat:
		return liveFragments == packetwire.LiveFragmentOriginalsVersion && offline <= packetwire.OfflineProvenanceVersion &&
			(fragments == 0 || fragments == packetwire.FragmentOriginalsVersion && offline == packetwire.OfflineProvenanceVersion)
	default:
		return false
	}
}
