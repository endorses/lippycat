package capture

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// liveInterfaceIndex is attached only at the physical live-capture boundary.
// In particular it must never replace a file reader's section-local IDB index.
type liveInterfaceIndex uint32

func cookedInterfaceIndex(packet gopacket.Packet) uint32 {
	if packet != nil {
		if cooked, ok := packet.LinkLayer().(*layers.LinuxSLL2); ok {
			return cooked.InterfaceIndex
		}
	}
	return 0
}

func stampLiveInterfaceIndex(packet gopacket.Packet, index uint32) {
	if packet == nil || packet.Metadata() == nil || index == 0 {
		return
	}
	metadata := packet.Metadata()
	for i, item := range metadata.AncillaryData {
		if previous, ok := item.(liveInterfaceIndex); ok {
			if uint32(previous) != index {
				items := append([]any(nil), metadata.AncillaryData...)
				items[i] = liveInterfaceIndex(index)
				metadata.AncillaryData = items
			}
			return
		}
	}
	items := make([]any, len(metadata.AncillaryData), len(metadata.AncillaryData)+1)
	copy(items, metadata.AncillaryData)
	metadata.AncillaryData = append(items, liveInterfaceIndex(index))
}

// CaptureInterfaceIndex returns the source-local interface index supplied by the
// capture backend, or the original cooked header stamped by live capture.
// File-reader indices retain their original namespace. Unknown or unrepresentable
// backend indices remain zero; names and encapsulated traffic supply no identity.
func CaptureInterfaceIndex(packet gopacket.Packet) uint32 {
	if packet == nil || packet.Metadata() == nil {
		return 0
	}
	for _, item := range packet.Metadata().AncillaryData {
		if index, ok := item.(liveInterfaceIndex); ok {
			return uint32(index)
		}
	}
	index := packet.Metadata().InterfaceIndex
	if index <= 0 || uint64(index) > uint64(^uint32(0)) {
		return 0
	}
	return uint32(index)
}
