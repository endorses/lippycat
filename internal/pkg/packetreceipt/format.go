package packetreceipt

import "github.com/endorses/lippycat/internal/pkg/packetwire"

const (
	fragmentCustodyFormat           = 4
	liveFragmentCustodyFormat       = 5
	offlineTCPCustodyFormat         = 6
	liveTCPCustodyFormat            = 7
	offlineTCPFragmentCustodyFormat = 8
	liveTCPFragmentCustodyFormat    = 9
)

// v3 seals retirement requests until the local consumer joins its output work.
// v4 additionally fences older readers after physical fragment preparation.
// v5 independently prepares custody of live fragment originals.
// v6 independently prepares custody of finite TCP SIP originals.
// v7 independently prepares custody of live TCP SIP originals.
// v8 adds custody of fragmented finite TCP SIP originals beside v1 records.
// v9 adds custody of fragmented live TCP SIP originals beside v1 records.
func validCustodyFormat(version int, offline, fragments, liveFragments, offlineTCP, liveTCP uint32) bool {
	if version < fragmentCustodyFormat && fragments != 0 || version < liveFragmentCustodyFormat && liveFragments != 0 ||
		version < offlineTCPCustodyFormat && offlineTCP != 0 || version < liveTCPCustodyFormat && liveTCP != 0 {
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
		return offlineTCP == packetwire.OfflineTCPOriginalsVersion && offline == packetwire.OfflineProvenanceVersion &&
			fragments <= packetwire.FragmentOriginalsVersion && liveFragments <= packetwire.LiveFragmentOriginalsVersion
	case liveTCPCustodyFormat:
		return liveTCP == packetwire.LiveTCPOriginalsVersion && offline <= packetwire.OfflineProvenanceVersion &&
			fragments <= packetwire.FragmentOriginalsVersion && liveFragments <= packetwire.LiveFragmentOriginalsVersion &&
			offlineTCP <= packetwire.OfflineTCPOriginalsVersion &&
			(fragments == 0 && offlineTCP == 0 || offline == packetwire.OfflineProvenanceVersion)
	case offlineTCPFragmentCustodyFormat:
		return offlineTCP == packetwire.OfflineTCPFragmentOriginalsVersion && offline == packetwire.OfflineProvenanceVersion &&
			fragments <= packetwire.FragmentOriginalsVersion && liveFragments <= packetwire.LiveFragmentOriginalsVersion &&
			liveTCP <= packetwire.LiveTCPOriginalsVersion
	case liveTCPFragmentCustodyFormat:
		return liveTCP == packetwire.LiveTCPFragmentOriginalsVersion && offline <= packetwire.OfflineProvenanceVersion &&
			fragments <= packetwire.FragmentOriginalsVersion && liveFragments <= packetwire.LiveFragmentOriginalsVersion &&
			offlineTCP <= packetwire.OfflineTCPFragmentOriginalsVersion &&
			(fragments == 0 && offlineTCP == 0 || offline == packetwire.OfflineProvenanceVersion)
	default:
		return false
	}
}
