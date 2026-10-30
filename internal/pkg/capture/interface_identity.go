package capture

import "github.com/google/gopacket"

// CaptureInterfaceIndex returns the source-local interface index supplied by the
// capture backend. Unknown or unrepresentable indices remain zero; names and
// encapsulated traffic never supply an inferred physical interface identity.
func CaptureInterfaceIndex(packet gopacket.Packet) uint32 {
	if packet == nil || packet.Metadata() == nil {
		return 0
	}
	index := packet.Metadata().InterfaceIndex
	if index <= 0 || uint64(index) > uint64(^uint32(0)) {
		return 0
	}
	return uint32(index)
}
