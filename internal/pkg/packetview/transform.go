package packetview

import (
	"encoding/binary"
	"errors"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// OuterEnvelope returns only a complete current outer network/transport
// envelope. It never searches nested decoded layers for a convenient match.
func networkOffset(packet gopacket.Packet) (int, error) {
	offset := 0
	for _, layer := range packet.Layers() {
		if layer == packet.NetworkLayer() {
			return offset, nil
		}
		offset += len(layer.LayerContents())
	}
	return 0, errors.New("packet view has no supported outer network header")
}

func extractVXLAN(view View) (View, error) {
	packet := view.Packet
	if packet == nil || packet.ErrorLayer() != nil || packet.Metadata().Truncated {
		return View{}, errors.New("incomplete VXLAN envelope")
	}
	udp, ok := packet.TransportLayer().(*layers.UDP)
	if !ok || udp.DstPort != 4789 || len(udp.Contents) != 8 || udp.Length < 16 || int(udp.Length) != len(udp.Contents)+len(udp.Payload) {
		return View{}, errors.New("invalid outer VXLAN transport")
	}
	vxlan, ok := packet.Layer(layers.LayerTypeVXLAN).(*layers.VXLAN)
	if !ok || !vxlan.ValidIDFlag || len(vxlan.Contents) != 8 || len(vxlan.Payload) < 14 {
		return View{}, errors.New("invalid VXLAN header or inner frame")
	}
	// Only the base RFC7348 envelope is currently interpreted. Unknown optional
	// flags/reserved fields remain opaque rather than changing the VNI namespace.
	if vxlan.Contents[0] != 0x08 || vxlan.Contents[1] != 0 || vxlan.Contents[2] != 0 || vxlan.Contents[3] != 0 || vxlan.Contents[7] != 0 {
		return View{}, errors.New("unsupported VXLAN header flags")
	}
	if fragment(packet) {
		return View{}, errors.New("fragmented VXLAN envelope needs contributor reconstruction")
	}
	if err := validateNetwork(packet); err != nil {
		return View{}, err
	}
	next := DecodeOuter(vxlan.Payload, layers.LinkTypeEthernet)
	copyCapture(next.Packet, packet)
	return next, nil
}

func rewriteESP(view View, step Step) (View, error) {
	packet := view.Packet
	if packet == nil || packet.ErrorLayer() != nil || packet.Metadata().Truncated || fragment(packet) {
		return View{}, errors.New("incomplete or fragmented ESP envelope")
	}
	if err := validateNetwork(packet); err != nil {
		return View{}, err
	}
	offset, err := networkOffset(packet)
	if err != nil {
		return View{}, err
	}
	var header int
	switch ip := packet.NetworkLayer().(type) {
	case *layers.IPv4:
		if ip.Protocol != layers.IPProtocolESP {
			return View{}, errors.New("ESP does not directly follow outer IPv4 header")
		}
		header = int(ip.IHL) * 4
	case *layers.IPv6:
		if ip.NextHeader != layers.IPProtocolESP {
			return View{}, errors.New("unsupported IPv6 ESP extension chain")
		}
		header = 40
	default:
		return View{}, errors.New("unsupported ESP outer network")
	}
	payload := packet.NetworkLayer().LayerPayload()
	if len(payload) < 8 || uint64(step.InnerLength) > uint64(len(payload)-8) {
		return View{}, errors.New("ESP recipe length exceeds original payload")
	}
	inner := payload[8 : 8+int(step.InnerLength)]
	switch layers.IPProtocol(step.Protocol) {
	case layers.IPProtocolUDP:
		if len(inner) < 8 || int(binary.BigEndian.Uint16(inner[4:6])) != len(inner) {
			return View{}, errors.New("invalid derived ESP UDP length")
		}
	case layers.IPProtocolTCP:
		if len(inner) < 20 || int(inner[12]>>4) < 5 || int(inner[12]>>4)*4 > len(inner) {
			return View{}, errors.New("invalid derived ESP TCP header")
		}
	default:
		return View{}, errors.New("unsupported ESP protocol")
	}
	if len(inner) > 65535 || header+len(inner) > 65535 && packet.NetworkLayer().LayerType() == layers.LayerTypeIPv4 {
		return View{}, errors.New("derived ESP network length overflows its header")
	}
	if offset < 0 || offset > len(packet.Data())-header {
		return View{}, errors.New("invalid ESP link framing")
	}
	raw := make([]byte, offset+header+len(inner))
	copy(raw, packet.Data()[:offset+header])
	copy(raw[offset+header:], inner)
	if packet.NetworkLayer().LayerType() == layers.LayerTypeIPv4 {
		raw[offset+9] = step.Protocol
		binary.BigEndian.PutUint16(raw[offset+2:offset+4], uint16(header+len(inner)))
		raw[offset+10], raw[offset+11] = 0, 0
	} else {
		raw[offset+6] = step.Protocol
		binary.BigEndian.PutUint16(raw[offset+4:offset+6], uint16(len(inner)))
	}
	next := DecodeOuter(raw, view.LinkType)
	copyCapture(next.Packet, packet)
	return next, nil
}

func copyCapture(to, from gopacket.Packet) {
	if to == nil || from == nil || from.Metadata() == nil {
		return
	}
	info := from.Metadata().CaptureInfo
	info.CaptureLength = len(to.Data())
	info.Length = len(to.Data())
	to.Metadata().CaptureInfo = info
}

func fragment(packet gopacket.Packet) bool {
	if ip, ok := packet.NetworkLayer().(*layers.IPv4); ok {
		return ip.FragOffset != 0 || ip.Flags&layers.IPv4MoreFragments != 0
	}
	return packet.Layer(layers.LayerTypeIPv6Fragment) != nil
}
func validateNetwork(packet gopacket.Packet) error {
	switch ip := packet.NetworkLayer().(type) {
	case *layers.IPv4:
		if ip.Version != 4 || ip.IHL < 5 || len(ip.Contents) != int(ip.IHL)*4 || binary.BigEndian.Uint16(ip.Contents[2:4]) == 0 || int(ip.Length) != len(ip.Contents)+len(ip.Payload) {
			return errors.New("invalid outer IPv4 length")
		}
	case *layers.IPv6:
		payload := len(ip.Payload)
		if ip.HopByHop != nil {
			payload += ip.HopByHop.ActualLength
		}
		if ip.Version != 6 || len(ip.Contents) != 40 || ip.Length == 0 || int(ip.Length) != payload {
			return errors.New("invalid or unsupported outer IPv6 length")
		}
	default:
		return errors.New("unsupported outer network")
	}
	return nil
}
