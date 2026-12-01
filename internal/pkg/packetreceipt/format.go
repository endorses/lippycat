package packetreceipt

import "github.com/endorses/lippycat/internal/pkg/packetwire"

const (
	fragmentCustodyFormat     = 4
	liveFragmentCustodyFormat = 5
	offlineTCPCustodyFormat   = 6
)

// v3 seals retirement requests until the local consumer joins its output work.
// v4 additionally fences older readers after physical fragment preparation.
// v5 independently prepares custody of live fragment originals.
// v6 independently prepares custody of finite TCP SIP originals.
func validCustodyFormat(version int, offline, fragments, liveFragments, tcp uint32) bool {
	if version < fragmentCustodyFormat && fragments != 0 || version < liveFragmentCustodyFormat && liveFragments != 0 || version < offlineTCPCustodyFormat && tcp != 0 {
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
	case offlineTCPCustodyFormat:
		return tcp == packetwire.OfflineTCPOriginalsVersion && offline == packetwire.OfflineProvenanceVersion &&
			fragments <= packetwire.FragmentOriginalsVersion && liveFragments <= packetwire.LiveFragmentOriginalsVersion
	default:
		return false
	}
}
