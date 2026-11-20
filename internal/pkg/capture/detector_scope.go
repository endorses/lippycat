package capture

import (
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// HasPacketEncapsulationStamp reports explicitly supplied stripped-envelope
// context, including a known-empty prefix. It does not decode or infer facts.
func HasPacketEncapsulationStamp(packet gopacket.Packet) bool {
	if packet != nil && packet.Metadata() != nil {
		for _, item := range packet.Metadata().AncillaryData {
			if _, ok := item.(espEncapsulationStamp); ok {
				return true
			}
		}
	}
	return false
}

// PacketEncapsulationScope returns the bounded ordered VLAN/tunnel facts visible
// in the analysis packet, including source-owned stripped-envelope stamps. A
// missing/unrepresentable path remains unavailable rather than known empty.
func PacketEncapsulationScope(packet gopacket.Packet) (observationscope.Scope, bool) {
	if packet == nil {
		return observationscope.Scope{}, false
	}
	var target gopacket.Layer
	for _, layer := range packet.Layers() {
		switch layer.(type) {
		case gopacket.TransportLayer:
			target = layer
		}
	}
	if target == nil {
		target = packet.NetworkLayer()
	}
	if target == nil {
		target = packet.LinkLayer()
	}
	prefix, _, ok := espPacketPrefix(packet, target)
	return prefix, ok
}

// OriginalPacketEncapsulation reconstructs scope with the same prefix ownership
// as native normalization. It never infers a stripped prefix from legacy bytes.
func OriginalPacketEncapsulation(record *OriginalRecord) (observationscope.Scope, bool) {
	if record == nil {
		return observationscope.Scope{}, false
	}
	return OriginalDataEncapsulation(record.Data(), record.LinkType(), record.Recipe())
}

// OriginalDataEncapsulation borrows original bytes and a validated observation
// recipe for this call only. It reconstructs the same bounded complete path as
// OriginalPacketEncapsulation without copying or retaining the physical data.
func OriginalDataEncapsulation(data []byte, link layers.LinkType, recipe packetview.Recipe) (observationscope.Scope, bool) {
	if err := recipe.Validate(); err != nil {
		return observationscope.Scope{}, false
	}
	current := packetview.DecodeOuter(data, link)
	status := current.Status
	for _, step := range recipe.Steps {
		var prefix observationscope.Scope
		var known bool
		var retained uint8
		switch step.Kind {
		case packetview.VXLAN:
			target := current.Packet.Layer(layers.LayerTypeVXLAN)
			prefix, _, known = espPacketPrefix(current.Packet, target)
		case packetview.ESPNULL:
			target := current.Packet.Layer(layers.LayerTypeIPSecESP)
			esp, ok := target.(*layers.IPSecESP)
			if !ok {
				return observationscope.Scope{}, false
			}
			key, ok := espPacketAssociation(current.Packet, target, esp.SPI)
			if !ok {
				return observationscope.Scope{}, false
			}
			prefix, known = espAssociationEncapsulation(key)
			retained = espRetainedVLANs(current.Packet)
		default:
			return observationscope.Scope{}, false
		}
		if !known {
			return observationscope.Scope{}, false
		}
		next, err := packetview.Apply(current.Packet.Data(), current.LinkType, packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{step}})
		if err != nil {
			return observationscope.Scope{}, false
		}
		status = next.Status
		// A partial recipe fences any remaining outer envelope. This helper is
		// the transformation owner, so reopen exactly that current envelope for
		// the next already validated step; semantic consumers keep the fence.
		next = packetview.DecodeOuter(next.Packet.Data(), next.LinkType)
		stampESPEncapsulation(next.Packet, prefix, retained)
		current = next
	}
	if status != packetview.Terminal {
		return observationscope.Scope{}, false
	}
	return PacketEncapsulationScope(current.Packet)
}
