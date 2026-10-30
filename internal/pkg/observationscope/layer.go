package observationscope

import (
	"encoding/binary"
	"net/netip"
)

type LayerKind uint8

const (
	LayerUnknown LayerKind = iota
	LayerVLAN
	LayerVXLAN
	LayerESP
)

const (
	vlanLayerBytes  = 5
	vxlanLayerBytes = 42
	espLayerBytes   = 38
)

// Layer is one immutable encapsulation fact. VLAN TCI retains priority/DEI as
// observed; deciding which facts participate in correlation is a caller policy.
type Layer struct {
	kind                        LayerKind
	tpid, tci                   uint16
	source, destination         netip.Addr
	sourcePort, destinationPort uint16
	identifier                  uint32
}

// NewVLANLayer preserves the supplied tag protocol and complete tag control field.
func NewVLANLayer(tpid, tci uint16) (Layer, error) {
	if tpid == 0 {
		return Layer{}, ErrInvalidScope
	}
	return Layer{kind: LayerVLAN, tpid: tpid, tci: tci}, nil
}

func validTunnelAddresses(source, destination netip.Addr) bool {
	return source.IsValid() && destination.IsValid() && source.Zone() == "" && destination.Zone() == "" && source.BitLen() == destination.BitLen()
}

// NewVXLANLayer preserves directed outer endpoints and a representable 24-bit VNI.
func NewVXLANLayer(source, destination netip.AddrPort, vni uint32) (Layer, error) {
	if !validTunnelAddresses(source.Addr(), destination.Addr()) || vni > 0xffffff {
		return Layer{}, ErrInvalidScope
	}
	return Layer{kind: LayerVXLAN, source: source.Addr(), destination: destination.Addr(), sourcePort: source.Port(), destinationPort: destination.Port(), identifier: vni}, nil
}

// NewESPLayer preserves directed outer addresses and the observed SPI.
func NewESPLayer(source, destination netip.Addr, spi uint32) (Layer, error) {
	if !validTunnelAddresses(source, destination) {
		return Layer{}, ErrInvalidScope
	}
	return Layer{kind: LayerESP, source: source, destination: destination, identifier: spi}, nil
}

func (l Layer) Kind() LayerKind { return l.kind }
func (l Layer) VLAN() (tpid, tci uint16, known bool) {
	if l.kind != LayerVLAN {
		return 0, 0, false
	}
	return l.tpid, l.tci, true
}
func (l Layer) VXLAN() (source, destination netip.AddrPort, vni uint32, known bool) {
	if l.kind != LayerVXLAN {
		return netip.AddrPort{}, netip.AddrPort{}, 0, false
	}
	return netip.AddrPortFrom(l.source, l.sourcePort), netip.AddrPortFrom(l.destination, l.destinationPort), l.identifier, true
}
func (l Layer) ESP() (source, destination netip.Addr, spi uint32, known bool) {
	if l.kind != LayerESP {
		return netip.Addr{}, netip.Addr{}, 0, false
	}
	return l.source, l.destination, l.identifier, true
}

func encodeLayers(layers []Layer) (string, error) {
	var storage [MaxEncapsulationBytes]byte
	encoded := storage[:0]
	for _, layer := range layers {
		switch layer.kind {
		case LayerVLAN:
			if layer.tpid == 0 {
				return "", ErrInvalidScope
			}
			encoded = append(encoded, byte(LayerVLAN))
			encoded = binary.BigEndian.AppendUint16(encoded, layer.tpid)
			encoded = binary.BigEndian.AppendUint16(encoded, layer.tci)
		case LayerVXLAN, LayerESP:
			if !validTunnelAddresses(layer.source, layer.destination) || (layer.kind == LayerVXLAN && layer.identifier > 0xffffff) {
				return "", ErrInvalidScope
			}
			family := IPv6
			if layer.source.Is4() {
				family = IPv4
			}
			encoded = append(encoded, byte(layer.kind), family)
			source, destination := layer.source.As16(), layer.destination.As16()
			encoded = append(encoded, source[:]...)
			encoded = append(encoded, destination[:]...)
			if layer.kind == LayerVXLAN {
				encoded = binary.BigEndian.AppendUint16(encoded, layer.sourcePort)
				encoded = binary.BigEndian.AppendUint16(encoded, layer.destinationPort)
			}
			encoded = binary.BigEndian.AppendUint32(encoded, layer.identifier)
		default:
			return "", ErrInvalidScope
		}
	}
	return string(encoded), nil
}

// Only New creates the private encoding; no external bytes enter this decoder.
func decodeLayers(encoded string) []Layer {
	var layers []Layer
	for len(encoded) != 0 {
		layer := Layer{kind: LayerKind(encoded[0])}
		size := vlanLayerBytes
		if layer.kind == LayerVLAN {
			layer.tpid = binary.BigEndian.Uint16([]byte(encoded[1:3]))
			layer.tci = binary.BigEndian.Uint16([]byte(encoded[3:5]))
		} else {
			var source, destination [16]byte
			copy(source[:], encoded[2:18])
			copy(destination[:], encoded[18:34])
			layer.source, layer.destination = netip.AddrFrom16(source), netip.AddrFrom16(destination)
			if encoded[1] == IPv4 {
				layer.source, layer.destination = layer.source.Unmap(), layer.destination.Unmap()
			}
			if layer.kind == LayerVXLAN {
				size = vxlanLayerBytes
				layer.sourcePort = binary.BigEndian.Uint16([]byte(encoded[34:36]))
				layer.destinationPort = binary.BigEndian.Uint16([]byte(encoded[36:38]))
				layer.identifier = binary.BigEndian.Uint32([]byte(encoded[38:42]))
			} else {
				size = espLayerBytes
				layer.identifier = binary.BigEndian.Uint32([]byte(encoded[34:38]))
			}
		}
		layers = append(layers, layer)
		encoded = encoded[size:]
	}
	return layers
}
