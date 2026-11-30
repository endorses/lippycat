package capture

import (
	"bytes"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// outerIPPrefix locates the link headers preceding the outer IP layer. Each
// decoded header must match its bounded position in the actual captured bytes.
// This avoids guessing an IP offset from payload lengths, which can omit capture
// padding or accidentally identify an inner packet in a different encapsulation.
func outerIPPrefix(original gopacket.Packet, linkType layers.LinkType) ([]byte, bool) {
	raw := original.Data()
	offset := 0
	// libpcap may return its platform DLT_RAW (12, or 14 on OpenBSD).
	rawIP := linkType == layers.LinkTypeRaw || linkType == 12 || linkType == 14
	for i, layer := range original.Layers() {
		contents := layer.LayerContents()
		if len(contents) == 0 || offset > len(raw) || len(contents) > len(raw)-offset || !bytes.Equal(contents, raw[offset:offset+len(contents)]) {
			return nil, false
		}
		switch header := layer.(type) {
		case *layers.Ethernet:
			if i != 0 || linkType != layers.LinkTypeEthernet || len(contents) != 14 {
				return nil, false
			}
		case *layers.Loopback:
			if i != 0 || (linkType != layers.LinkTypeNull && linkType != layers.LinkTypeLoop) || len(contents) != 4 {
				return nil, false
			}
		case *layers.LinuxSLL:
			if i != 0 || linkType != layers.LinkTypeLinuxSLL || len(contents) != 16 {
				return nil, false
			}
		case *layers.LinuxSLL2:
			if i != 0 || linkType != layers.LinkTypeLinuxSLL2 || len(contents) != 20 {
				return nil, false
			}
		case *layers.Dot1Q:
			if i == 0 || len(contents) != 4 || (linkType != layers.LinkTypeEthernet && linkType != layers.LinkTypeLinuxSLL && linkType != layers.LinkTypeLinuxSLL2) {
				return nil, false
			}
		case *layers.IPv4:
			if (i == 0 && !rawIP && linkType != layers.LinkTypeIPv4) || layer != original.NetworkLayer() || header.Version != 4 || header.IHL < 5 || len(contents) != int(header.IHL)*4 || contents[0]>>4 != 4 {
				return nil, false
			}
			return raw[:offset], true
		case *layers.IPv6:
			if (i == 0 && !rawIP && linkType != layers.LinkTypeIPv6) || layer != original.NetworkLayer() || header.Version != 6 || len(contents) != 40 || contents[0]>>4 != 6 {
				return nil, false
			}
			return raw[:offset], true
		default:
			return nil, false
		}
		offset += len(contents)
	}
	return nil, false
}

// Use the completing frame's exact link prefix. Reserializing its layers
// would lose loopback byte order and unused cooked address bytes.
func rebuildOuterIPPacket(original gopacket.Packet, ip gopacket.SerializableLayer, payload []byte, linkType layers.LinkType) gopacket.Packet {
	prefix, ok := outerIPPrefix(original, linkType)
	if !ok || original.NetworkLayer() == nil || original.NetworkLayer().LayerType() != ip.LayerType() {
		logger.Debug("Cannot rebuild packet with invalid outer framing", "link_type", uint32(linkType))
		return original
	}
	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, gopacket.Payload(payload)); err != nil {
		logger.Debug("Failed to serialize reassembled IP packet", "error", err)
		return original
	}
	header, err := buffer.PrependBytes(len(prefix))
	if err != nil {
		logger.Debug("Failed to retain reassembled link framing", "error", err)
		return original
	}
	copy(header, prefix)
	if linkType == layers.LinkTypeEthernet && len(buffer.Bytes()) < 60 {
		// Match the Ethernet serializer's minimum frame length without FCS.
		padding, err := buffer.AppendBytes(60 - len(buffer.Bytes()))
		if err != nil {
			logger.Debug("Failed to pad reassembled Ethernet frame", "error", err)
			return original
		}
		clear(padding)
	}
	packet := packetview.DecodeOuter(buffer.Bytes(), linkType).Packet
	if metadata := original.Metadata(); metadata != nil {
		packet.Metadata().Timestamp = metadata.Timestamp
		packet.Metadata().InterfaceIndex = metadata.InterfaceIndex
		packet.Metadata().CaptureLength = len(buffer.Bytes())
		packet.Metadata().Length = len(buffer.Bytes())
	}
	return packet
}
