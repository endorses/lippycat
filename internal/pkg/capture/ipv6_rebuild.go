package capture

import (
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Rebuild the complete transport view using the completing fragment's framing.
func rebuildReassembledIPv6Packet(original gopacket.Packet, reassembledIP *layers.IPv6, linkType layers.LinkType) gopacket.Packet {
	return rebuildOuterIPPacket(original, reassembledIP, reassembledIP.Payload, linkType)
}
