package packetview

import "github.com/google/gopacket"

// TCPOriginalRecord is a borrowed physical member of one finite file group.
// Its link and interface are defined by the accompanying file provenance.
type TCPOriginalRecord struct {
	Data            []byte
	Capture         gopacket.CaptureInfo
	PhysicalOrdinal uint64
}
