package packetview

import "github.com/google/gopacket"

// TCPOriginalRecord is a borrowed physical member of one verified TCP group.
// Its link and interface are defined by the accompanying capture provenance.
type TCPOriginalRecord struct {
	Data            []byte
	Capture         gopacket.CaptureInfo
	PhysicalOrdinal uint64
}

// LiveTCPProvenance identifies the physical capture and the TCP member that
// completed one selected message. The policy generation is an observed fact.
type LiveTCPProvenance struct {
	CaptureEpoch      string
	HandleIndex       uint32
	PolicyGeneration  uint64
	CompletionOrdinal uint64
}
