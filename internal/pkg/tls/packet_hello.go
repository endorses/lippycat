//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"encoding/binary"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// ParsePacketHello supplies packet-local selection evidence only when one
// complete hello occupies the entire immediate TCP payload. Parse and
// RecognizesPayload retain their prefix-oriented metadata/hint behavior.
// Reconstructed or coalesced messages require a native contributor owner;
// interpreting a prefix never selects its unexamined suffix.
func (p *Parser) ParsePacketHello(packet gopacket.Packet) *types.TLSMetadata {
	if packet == nil || packet.NetworkLayer() == nil || packet.Metadata() == nil || packet.Metadata().Truncated || packet.Metadata().CaptureLength < packet.Metadata().Length {
		return nil
	}
	tcp, ok := packet.TransportLayer().(*layers.TCP)
	if !ok {
		return nil
	}
	var parent gopacket.Layer
	complete := false
	for _, layer := range packet.Layers() {
		if ip, ok := layer.(*layers.IPv4); ok && (ip.FragOffset != 0 || ip.Flags&layers.IPv4MoreFragments != 0) {
			return nil
		}
		if layer.LayerType() == layers.LayerTypeIPv6Fragment {
			return nil
		}
		if layer == tcp {
			complete = parent != nil && len(parent.LayerPayload()) == len(tcp.Contents)+len(tcp.Payload)
			break
		}
		parent = layer
	}
	if !complete {
		return nil
	}
	payload := tcp.Payload
	version, handshake := payloadHandshake(payload)
	if handshake == nil || int(binary.BigEndian.Uint16(payload[3:5]))+5 != len(payload) || len(handshake)+5 != len(payload) {
		return nil
	}
	if handshake[0] != HandshakeTypeClientHello && handshake[0] != HandshakeTypeServerHello {
		return nil
	}
	return p.ParseHandshake(version, handshake)
}
