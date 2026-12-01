package packetview

import "github.com/google/gopacket"

// TCPOriginalRecord is a borrowed physical member of one verified TCP group.
// Its link and interface are defined by the accompanying capture provenance.
type TCPOriginalRecord struct {
	Data               []byte
	Capture            gopacket.CaptureInfo
	PhysicalOrdinal    uint64
	FragmentCompletion TCPFragmentCompletion
}

// TCPFragmentCompletion identifies the final physical observation of an IP
// datagram reassembled to a TCP segment. Ordinal zero can be known.
type TCPFragmentCompletion struct {
	Ordinal uint64
	Known   bool
}

// LiveTCPProvenance identifies the physical capture and the TCP member that
// completed one selected message. The policy generation is an observed fact.
type LiveTCPProvenance struct {
	CaptureEpoch      string
	HandleIndex       uint32
	PolicyGeneration  uint64
	CompletionOrdinal uint64
}
