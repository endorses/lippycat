package capture

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// normalizePacketView may own one physical observation. Products assembled
// from multiple fragments retain their legacy representation.
func normalizePacketView(original gopacket.Packet, link layers.LinkType, legacy bool, spis *ttlCache[espAssociationKey, layers.IPProtocol], fragments *ttlCache[espFragmentKey, ipv6FragInfo], config *OfflineESPConfig) (gopacket.Packet, layers.LinkType, *OriginalRecord, error) {
	if legacy {
		packet := original
		if inner, ok := decapsulateVXLAN(packet); ok {
			packet, link = inner, layers.LinkTypeEthernet
		}
		if captureESPEnabled(config) {
			if inner, ok := decapsulateESPNullWithCache(packet, spis, config); ok {
				packet = inner
			} else if inner, ok := decapsulateIPv6FragmentESPWithCaches(packet, spis, fragments, config); ok {
				packet = inner
			}
		}
		// A legacy view can already be a subslice after traversal reached an
		// inner fragment. It has no physical OriginalRecord owner with which a
		// queue can account for that hidden prefix. Detach the final extent;
		// this remains a legacy analysis product, never a physical original.
		data := make([]byte, len(packet.Data()))
		copy(data, packet.Data())
		owned := packetview.DecodeOuter(data, link).Packet
		*owned.Metadata() = *packet.Metadata()
		packet = owned
		return packet, link, nil, nil
	}
	current := packetview.DecodeOuter(original.Data(), link)
	truncated := current.Packet.Metadata().Truncated
	*current.Packet.Metadata() = *original.Metadata()
	current.Packet.Metadata().Truncated = current.Packet.Metadata().Truncated || truncated
	recipe := packetview.Recipe{Version: packetview.Version}
	for len(recipe.Steps) < packetview.MaxSteps {
		if current.Packet.ErrorLayer() != nil || current.Packet.Metadata().Truncated {
			break
		}
		if ip, ok := current.Packet.NetworkLayer().(*layers.IPv4); ok && len(ip.Contents) >= 4 && binary.BigEndian.Uint16(ip.Contents[2:4]) == 0 {
			break
		}
		if isIPFragment(current.Packet) {
			break
		}
		var step packetview.Step
		var next gopacket.Packet
		nextLink := current.LinkType
		var nextStatus packetview.Status
		if current.Packet.Layer(layers.LayerTypeVXLAN) != nil {
			step = packetview.Step{Kind: packetview.VXLAN}
			// Validate envelope/flags before a helper can inspect the inner bytes or
			// populate interpretation caches under an invalid tunnel namespace.
			validated, err := packetview.Apply(current.Packet.Data(), current.LinkType, packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{step}})
			if err != nil {
				break
			}
			inner, ok := decapsulateVXLAN(current.Packet)
			if !ok {
				break
			}
			next, nextLink, nextStatus = inner, layers.LinkTypeEthernet, validated.Status
		} else if current.Packet.Layer(layers.LayerTypeIPSecESP) != nil && captureESPEnabled(config) {
			inner, ok := decapsulateESPNullWithCache(current.Packet, spis, config)
			if !ok {
				break
			}
			network := inner.NetworkLayer()
			if network == nil {
				break
			}
			var protocol uint8
			switch inner.TransportLayer().(type) {
			case *layers.TCP:
				protocol = uint8(layers.IPProtocolTCP)
			case *layers.UDP:
				protocol = uint8(layers.IPProtocolUDP)
			default:
				break
			}
			if protocol == 0 {
				break
			}
			step = packetview.Step{Kind: packetview.ESPNULL, Protocol: protocol, InnerLength: uint32(len(network.LayerPayload()))}
			replay, err := packetview.Apply(current.Packet.Data(), current.LinkType, packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{step}})
			if err != nil || !bytes.Equal(replay.Packet.Data(), inner.Data()) {
				break
			}
			next, nextStatus = inner, replay.Status
		} else {
			break
		}
		recipe.Steps = append(recipe.Steps, step)
		current = packetview.View{Packet: next, LinkType: nextLink, Status: nextStatus}
	}
	// Check the terminal fragment after the loop so a final allowed tunnel step
	// receives the same validation as a shallower one. Each recorded step has
	// already passed single-frame replay validation. VXLAN can expose a
	// captured Ethernet fragment, including after an ESP transport rewrite.
	if isIPFragment(current.Packet) && !originalIncludesIPv4Fragment(original, current, recipe) {
		return normalizePacketView(current.Packet, current.LinkType, true, spis, fragments, config)
	}
	record, err := NewOriginalRecord(original.Data(), link, original.Metadata().CaptureInfo, recipe)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("retain original packet view: %w", err)
	}
	replay, err := packetview.Apply(record.Data(), record.LinkType(), record.Recipe())
	if err != nil {
		return nil, 0, nil, fmt.Errorf("replay original packet view: %w", err)
	}
	// Preserve local source/capture facts separately from the physical snapshot.
	metadata := *current.Packet.Metadata()
	metadata.CaptureLength = len(replay.Packet.Data())
	metadata.Length = len(replay.Packet.Data())
	if len(recipe.Steps) == 0 {
		metadata.CaptureInfo = original.Metadata().CaptureInfo
	}
	truncated = replay.Packet.Metadata().Truncated
	*replay.Packet.Metadata() = metadata
	replay.Packet.Metadata().Truncated = replay.Packet.Metadata().Truncated || truncated
	packetview.StampStatus(replay.Packet, replay.Status)
	StampOriginalRecord(replay.Packet, record)
	return replay.Packet, replay.LinkType, record, nil
}

func originalIncludesIPv4Fragment(original gopacket.Packet, view packetview.View, recipe packetview.Recipe) bool {
	if len(recipe.Steps) == 0 || recipe.Steps[len(recipe.Steps)-1].Kind != packetview.VXLAN {
		return false
	}
	meta := original.Metadata()
	if meta.Length != len(original.Data()) || meta.CaptureLength != len(original.Data()) {
		return false
	}
	packet := view.Packet
	if view.Status != packetview.Terminal || packet.Metadata().Truncated || packet.ErrorLayer() != nil {
		return false
	}
	ip, ok := packet.NetworkLayer().(*layers.IPv4)
	// gopacket treats a zero wire length as the size of the captured buffer.
	return ok && isIPv4Fragment(ip) && len(ip.Contents) >= 4 && binary.BigEndian.Uint16(ip.Contents[2:4]) != 0 && validateIPv4Fragment(ip) == nil
}

// boundedSourceReader prevents eager nested decoding before the first source
// normalization decision. ReadPacketData supplies independently owned bytes.
type boundedSourceReader struct {
	source gopacket.PacketDataSource
	link   layers.LinkType
}

func (r boundedSourceReader) NextPacket() (gopacket.Packet, error) {
	data, info, err := r.source.ReadPacketData()
	if err != nil {
		return nil, err
	}
	packet := packetview.DecodeOuter(data, r.link).Packet
	packet.Metadata().CaptureInfo = info
	packet.Metadata().Truncated = packet.Metadata().Truncated || info.CaptureLength < info.Length
	return packet, nil
}
