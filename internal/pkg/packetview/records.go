package packetview

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// OriginalRecords exposes one selected product's physical capture records in
// capture order, without changing its decoded analysis representation.
type OriginalRecords interface {
	Len() int
	CapturedRecord(int) ([]byte, layers.LinkType, gopacket.CaptureInfo, bool)
}

func (g *FragmentOriginals) CapturedRecord(i int) ([]byte, layers.LinkType, gopacket.CaptureInfo, bool) {
	data, link, info, _, known := g.Record(i)
	return data, link, info, known
}

// TCPOriginals borrows records held by a native SIP message result lease.
type TCPOriginals []*OriginalRecord

func (g TCPOriginals) Len() int { return len(g) }

func (g TCPOriginals) CapturedRecord(i int) ([]byte, layers.LinkType, gopacket.CaptureInfo, bool) {
	record := g[i]
	info := record.CaptureInfo()
	return record.Data(), record.LinkType(), info, !info.Timestamp.IsZero()
}
