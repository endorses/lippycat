package dns

import (
	"encoding/binary"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// PacketWire returns one complete original UDP message or one exact TCP frame.
// It never reconstructs, relabels, or accepts a fragment/coalesced frame prefix.
func PacketWire(packet gopacket.Packet) ([]byte, bool) {
	if packet == nil || packet.Metadata() == nil || packet.Metadata().Truncated || packet.Metadata().CaptureLength < packet.Metadata().Length {
		return nil, false
	}
	if ip, ok := packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok && (ip.FragOffset != 0 || ip.Flags&layers.IPv4MoreFragments != 0) {
		return nil, false
	}
	if packet.Layer(layers.LayerTypeIPv6Fragment) != nil {
		return nil, false
	}
	var wire []byte
	switch transport := packet.TransportLayer().(type) {
	case *layers.UDP:
		if int(transport.Length) != len(transport.Payload)+8 {
			return nil, false
		}
		// UDP decoding clips its payload at the declared UDP length. Inspect
		// its immediate IP/extension parent so an omitted IP-payload tail
		// cannot borrow DNS authority. Link padding is outside that parent.
		var parent gopacket.Layer
		complete := false
		for _, layer := range packet.Layers() {
			if layer == transport {
				complete = parent != nil && len(parent.LayerPayload()) == int(transport.Length)
				break
			}
			parent = layer
		}
		if !complete {
			return nil, false
		}
		wire = transport.Payload
	case *layers.TCP:
		if len(transport.Payload) < 2 || int(binary.BigEndian.Uint16(transport.Payload[:2])) != len(transport.Payload)-2 {
			return nil, false
		}
		wire = transport.Payload[2:]
	default:
		return nil, false
	}
	return wire, ValidateWire(wire)
}

// VisitSelectionNames validates the entire message before visiting any question,
// answer owner or answer CNAME. One fixed name scratch replaces materialized
// question/record trees. Borrowed payload must stay immutable until return.
func VisitSelectionNames(wire []byte, visit func(string)) bool {
	if !ValidateWire(wire) {
		return false
	}
	name := func(offset, limit int) int {
		var buffer [255]byte
		n := 0
		end, _ := walkWireName(wire, offset, limit, func(label []byte) {
			if len(label) == 0 {
				return
			}
			if n != 0 {
				buffer[n] = '.'
				n++
			}
			n += copy(buffer[n:], label)
		})
		if n != 0 && visit != nil {
			visit(string(buffer[:n]))
		}
		return end
	}
	offset := 12
	for i := 0; i < int(binary.BigEndian.Uint16(wire[4:6])); i++ {
		offset = name(offset, len(wire)) + 4
	}
	for i := 0; i < int(binary.BigEndian.Uint16(wire[6:8])); i++ {
		end := name(offset, len(wire))
		kind := binary.BigEndian.Uint16(wire[end : end+2])
		start := end + 10
		offset = start + int(binary.BigEndian.Uint16(wire[end+8:end+10]))
		if kind == 5 {
			name(start, offset)
		}
	}
	return true
}
