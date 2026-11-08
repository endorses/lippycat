package capture

import (
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// OriginalRecord is the shared immutable physical capture and derivation owner.
type OriginalRecord = packetview.OriginalRecord

func NewOriginalRecord(data []byte, link layers.LinkType, info gopacket.CaptureInfo, recipe packetview.Recipe) (*OriginalRecord, error) {
	return packetview.NewOriginalRecord(data, link, info, recipe)
}
func CloneOriginalRecord(record *OriginalRecord) (*OriginalRecord, error) {
	return packetview.CloneOriginalRecord(record)
}
func RetainedOriginalRecordSize(record *OriginalRecord) (uint64, bool) {
	return packetview.RetainedOriginalRecordSize(record)
}

type originalRecordStamp struct{ record *OriginalRecord }

// OriginalRecordForPacket recovers immutable ownership through packet-only
// callbacks. It never guesses that a reconstructed completing frame is original.
func OriginalRecordForPacket(packet gopacket.Packet) *OriginalRecord {
	if packet != nil && packet.Metadata() != nil {
		for _, item := range packet.Metadata().AncillaryData {
			if stamp, ok := item.(originalRecordStamp); ok {
				return stamp.record
			}
		}
	}
	return nil
}
func (info PacketInfo) OriginalRecord() *OriginalRecord {
	if info.Original != nil {
		return info.Original
	}
	return OriginalRecordForPacket(info.Packet)
}
func StampOriginalRecord(packet gopacket.Packet, record *OriginalRecord) {
	if packet == nil || packet.Metadata() == nil {
		return
	}
	metadata := packet.Metadata()
	items := make([]any, 0, len(metadata.AncillaryData)+1)
	for _, item := range metadata.AncillaryData {
		if _, old := item.(originalRecordStamp); !old {
			items = append(items, item)
		}
	}
	if record != nil {
		items = append(items, originalRecordStamp{record: record})
	}
	metadata.AncillaryData = items
}
