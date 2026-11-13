package capture

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ESP interpretation is local to an exact observation, encapsulation and
// directed network namespace. Unlike flow correlation, this key never projects
// away a supplied physical source or interface identity.
type espNamespaceKey struct {
	source        observationscope.Scope
	encapsulation observationscope.Scope
	from, to      netip.Addr
	version       uint8
}

type espAssociationKey struct {
	namespace espNamespaceKey
	spi       uint32
}

type espFragmentKey struct {
	namespace  espNamespaceKey
	identifier uint32
}

// espEncapsulationStamp retains an owned, bounded immutable prefix stripped by
// decapsulation. It does not change observation scope or correlation policy.
type espEncapsulationStamp struct {
	prefix        observationscope.Scope
	retainedVLANs uint8 // Leading tags retained in the current frame and already recorded in prefix.
}

func stampESPEncapsulation(packet gopacket.Packet, prefix observationscope.Scope, retained ...uint8) {
	if packet == nil || packet.Metadata() == nil {
		return
	}
	metadata := packet.Metadata()
	items := make([]any, 0, len(metadata.AncillaryData)+1)
	for _, item := range metadata.AncillaryData {
		if _, previous := item.(espEncapsulationStamp); !previous {
			items = append(items, item)
		}
	}
	var tags uint8
	if len(retained) != 0 {
		tags = retained[0]
	}
	metadata.AncillaryData = append(items, espEncapsulationStamp{prefix: prefix, retainedVLANs: tags})
}

func copyESPObservationContext(to, from gopacket.Packet) {
	StampObservationScope(to, PacketObservationScope(from))
	if from == nil || from.Metadata() == nil {
		return
	}
	for _, item := range from.Metadata().AncillaryData {
		if stamp, ok := item.(espEncapsulationStamp); ok {
			stampESPEncapsulation(to, stamp.prefix, stamp.retainedVLANs)
			return
		}
	}
}

func espNetworkEndpoints(network gopacket.NetworkLayer) (netip.Addr, netip.Addr, uint8, bool) {
	switch ip := network.(type) {
	case *layers.IPv4:
		if ip == nil || ip.Version != 4 || ip.IHL < 5 || len(ip.Contents) < int(ip.IHL)*4 || ip.SrcIP.To4() == nil || ip.DstIP.To4() == nil {
			break
		}
		source, ok := netip.AddrFromSlice(ip.SrcIP.To4())
		destination, valid := netip.AddrFromSlice(ip.DstIP.To4())
		return source, destination, 4, ok && valid
	case *layers.IPv6:
		if ip == nil || ip.Version != 6 || len(ip.Contents) < 40 || ip.SrcIP.To16() == nil || ip.DstIP.To16() == nil {
			break
		}
		source, ok := netip.AddrFromSlice(ip.SrcIP.To16())
		destination, valid := netip.AddrFromSlice(ip.DstIP.To16())
		return source, destination, 6, ok && valid
	}
	return netip.Addr{}, netip.Addr{}, 0, false
}

// espPacketPrefix records the ordered validated VLAN/tunnel prefix up to
// target. Missing or unrepresentable context fails closed instead of reusing a
// shorter known namespace. It does not claim bounded decoding of arbitrary
// input; the broader transformation traversal remains separately owned.
func espPacketPrefix(packet gopacket.Packet, target gopacket.Layer) (observationscope.Scope, gopacket.NetworkLayer, bool) {
	if packet == nil || target == nil {
		return observationscope.Scope{}, nil, false
	}
	var path []observationscope.Layer
	var skipVLANs uint8
	if metadata := packet.Metadata(); metadata != nil {
		for _, item := range metadata.AncillaryData {
			if stamp, ok := item.(espEncapsulationStamp); ok {
				var known bool
				path, known = stamp.prefix.Encapsulation()
				skipVLANs = stamp.retainedVLANs
				if !known {
					return observationscope.Scope{}, nil, false
				}
				break
			}
		}
	}
	var network gopacket.NetworkLayer
	var udp *layers.UDP
	var protocol layers.EthernetType
	for _, layer := range packet.Layers() {
		var fact observationscope.Layer
		var err error
		appendFact := false
		switch value := layer.(type) {
		case *layers.Ethernet:
			protocol = value.EthernetType
		case *layers.LinuxSLL:
			protocol = value.EthernetType
		case *layers.LinuxSLL2:
			protocol = value.EthernetType
		case *layers.Dot1Q:
			if len(value.Contents) < 4 || protocol == 0 {
				return observationscope.Scope{}, nil, false
			}
			fact, err = observationscope.NewVLANLayer(uint16(protocol), binary.BigEndian.Uint16(value.Contents[:2]))
			protocol = value.Type
			if skipVLANs != 0 {
				skipVLANs--
			} else {
				appendFact = true
			}
		case *layers.IPv4:
			network, udp = value, nil
		case *layers.IPv6:
			network, udp = value, nil
		case *layers.UDP:
			udp = value
		case *layers.VXLAN:
			from, to, _, valid := espNetworkEndpoints(network)
			if !valid || udp == nil || len(udp.Contents) < 8 || len(value.Contents) < 8 || !value.ValidIDFlag {
				return observationscope.Scope{}, nil, false
			}
			fact, err = observationscope.NewVXLANLayer(netip.AddrPortFrom(from, uint16(udp.SrcPort)), netip.AddrPortFrom(to, uint16(udp.DstPort)), value.VNI)
			appendFact = true
		}
		if err != nil {
			return observationscope.Scope{}, nil, false
		}
		if appendFact {
			if len(path) >= observationscope.MaxEncapsulationLayers {
				return observationscope.Scope{}, nil, false
			}
			path = append(path, fact)
		}
		if layer == target {
			prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: path})
			return prefix, network, err == nil && skipVLANs == 0
		}
		// Never walk through an unnormalized ESP/fragment envelope looking for
		// another packet's interpretation state.
		if layer.LayerType() == layers.LayerTypeIPSecESP || layer.LayerType() == layers.LayerTypeIPv6Fragment {
			return observationscope.Scope{}, nil, false
		}
	}
	return observationscope.Scope{}, nil, false
}

func espPacketNamespace(packet gopacket.Packet, target gopacket.Layer) (espNamespaceKey, bool) {
	prefix, network, valid := espPacketPrefix(packet, target)
	if !valid {
		return espNamespaceKey{}, false
	}
	from, to, version, valid := espNetworkEndpoints(network)
	if !valid {
		return espNamespaceKey{}, false
	}
	return espNamespaceKey{source: PacketObservationScope(packet), encapsulation: prefix, from: from, to: to, version: version}, true
}

func espPacketAssociation(packet gopacket.Packet, target gopacket.Layer, spi uint32) (espAssociationKey, bool) {
	namespace, valid := espPacketNamespace(packet, target)
	return espAssociationKey{namespace: namespace, spi: spi}, valid
}

func espAssociationEncapsulation(key espAssociationKey) (observationscope.Scope, bool) {
	path, known := key.namespace.encapsulation.Encapsulation()
	if !known || len(path) >= observationscope.MaxEncapsulationLayers {
		return observationscope.Scope{}, false
	}
	fact, err := observationscope.NewESPLayer(key.namespace.from, key.namespace.to, key.spi)
	if err != nil {
		return observationscope.Scope{}, false
	}
	path = append(path, fact)
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: path})
	return prefix, err == nil
}

func espPacketEncapsulation(packet gopacket.Packet, target gopacket.Layer) (observationscope.Scope, bool) {
	prefix, _, valid := espPacketPrefix(packet, target)
	return prefix, valid
}

func espRetainedVLANs(packet gopacket.Packet) uint8 {
	var count uint8
	for _, layer := range packet.Layers() {
		switch layer.(type) {
		case *layers.Dot1Q:
			count++
		case *layers.IPv4, *layers.IPv6:
			return count
		}
	}
	return count
}

// StampDerivedEncapsulation transfers an already checked source-owned prefix to
// a fresh derived packet whose outer bytes were removed by local processing.
// It preserves the original observation stamp and grants no selection authority.
// Callers must never use it to relabel a received original packet.
func StampDerivedEncapsulation(packet gopacket.Packet, prefix observationscope.Scope) error {
	if packet == nil || packet.Metadata() == nil {
		return observationscope.ErrInvalidScope
	}
	layers, known := prefix.Encapsulation()
	if !known {
		return observationscope.ErrInvalidScope
	}
	checked, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: layers})
	if err != nil {
		return err
	}
	if checked != prefix {
		return observationscope.ErrInvalidScope
	}
	stampESPEncapsulation(packet, prefix)
	return nil
}

// DerivedEncapsulationRetentionBytes measures the checked annotation before a
// fresh derived packet retains it. Immutable prefix text is charged per owner.
func DerivedEncapsulationRetentionBytes(prefix observationscope.Scope) (uint64, bool) {
	path, known := prefix.Encapsulation()
	if !known {
		return 0, false
	}
	checked, err := observationscope.New(observationscope.Facts{EncapsulationKnown: true, Layers: path})
	if err != nil || checked != prefix {
		return 0, false
	}
	return uint64(unsafe.Sizeof(espEncapsulationStamp{})) + uint64(unsafe.Sizeof(any(nil))) + uint64(prefix.RetainedTextBytes()), true
}
