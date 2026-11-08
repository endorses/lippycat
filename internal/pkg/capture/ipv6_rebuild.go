package capture

import (
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// rebuildReassembledIPv6Packet produces a complete gopacket.Packet from a
// reassembled IPv6 layer, so downstream decoding sees an intact transport
// layer. It is the IPv6 analogue of rebuildReassembledPacket and preserves
// the original Ethernet/VLAN framing and capture metadata.
func rebuildReassembledIPv6Packet(original gopacket.Packet, reassembledIP *layers.IPv6, linkType layers.LinkType) gopacket.Packet {
	if linkType == layers.LinkTypeLinuxSLL || linkType == layers.LinkTypeLinuxSLL2 {
		return rebuildCookedPacket(original, reassembledIP, reassembledIP.Payload, linkType)
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}

	var ethLayer *layers.Ethernet
	if eth := original.Layer(layers.LayerTypeEthernet); eth != nil {
		ethLayer = eth.(*layers.Ethernet)
	}

	// Preserve a VLAN tag if present — it sits between Ethernet and IP.
	var dot1qLayer *layers.Dot1Q
	if dot1q := original.Layer(layers.LayerTypeDot1Q); dot1q != nil {
		dot1qLayer = dot1q.(*layers.Dot1Q)
	}

	var err error
	switch {
	case ethLayer != nil && dot1qLayer != nil:
		err = gopacket.SerializeLayers(buf, opts,
			ethLayer, dot1qLayer, reassembledIP,
			gopacket.Payload(reassembledIP.Payload))
	case ethLayer != nil:
		err = gopacket.SerializeLayers(buf, opts,
			ethLayer, reassembledIP,
			gopacket.Payload(reassembledIP.Payload))
	default:
		// No Ethernet layer (loopback or raw IP capture).
		err = gopacket.SerializeLayers(buf, opts,
			reassembledIP,
			gopacket.Payload(reassembledIP.Payload))
	}

	if err != nil {
		logger.Debug("Failed to serialize reassembled IPv6 packet", "error", err)
		return original // incomplete, but better than dropping outright
	}

	newPacket := packetview.DecodeOuter(buf.Bytes(), linkType).Packet

	// Preserve original capture metadata (timestamp, lengths).
	if original.Metadata() != nil {
		newMeta := newPacket.Metadata()
		newMeta.Timestamp = original.Metadata().Timestamp
		newMeta.InterfaceIndex = original.Metadata().InterfaceIndex
		newMeta.CaptureLength = len(buf.Bytes())
		newMeta.Length = len(buf.Bytes())
	}

	return newPacket
}
