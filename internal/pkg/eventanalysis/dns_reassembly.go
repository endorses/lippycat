package eventanalysis

import (
	"encoding/binary"
	"strings"

	"github.com/endorses/lippycat/api/gen/data"
	dnsparser "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const minDNSMessageBytes = 12

func (r *Runtime) isDNSPort(port uint16) bool {
	for _, configured := range r.cfg.Policy.EffectiveDNS().Ports {
		if configured == port {
			return true
		}
	}
	return false
}

// rawDNSDatagram accepts complete UDP messages on configured DNS ports or an
// explicit DNS hint. A hint selects validation; it never substitutes for it.
// TCP messages must instead pass through the ordered, length-delimited parser.
func (r *Runtime) rawDNSDatagram(packet gopacket.Packet, hint string) *data.DNSMetadata {
	message := r.rawDNSMessage(packet, hint)
	if message == nil {
		return nil
	}
	return message.metadata
}
func (r *Runtime) rawDNSMessage(packet gopacket.Packet, hint string) *completedDNSMessage {
	if packet == nil || packet.Metadata().Truncated {
		return nil
	}
	udp, ok := packet.TransportLayer().(*layers.UDP)
	if !ok {
		return nil
	}
	configured := r.isDNSPort(uint16(udp.SrcPort)) || r.isDNSPort(uint16(udp.DstPort))
	if !configured && (r.cfg.DNS != nil || hint != "dns") {
		return nil
	}
	if info := packet.Metadata().CaptureInfo; info.CaptureLength < info.Length {
		return nil
	}
	return r.completeDNSMessage(udp.Payload)
}

// completeDNSMetadata validates every declared section before using the shared
// parser. ParseRaw deliberately tolerates partial data for other consumers;
// canonical observations must not turn that recovery behavior into evidence.
func (r *Runtime) completeDNSMetadata(payload []byte) *data.DNSMetadata {
	message := r.completeDNSMessage(payload)
	if message == nil {
		return nil
	}
	return message.metadata
}
func (r *Runtime) completeDNSMessage(payload []byte) *completedDNSMessage {
	if len(payload) < minDNSMessageBytes || (r.cfg.DNS != nil || r.dnsQueries != nil) && !validateDNSWire(payload) {
		return nil
	}
	// The decoder must not extend a short question into spare capacity owned by
	// the following TCP frame. Its slicing checks rely on capacity as well as
	// length; constrain both to this exact message before decoding.
	payload = payload[:len(payload):len(payload)]
	// Use gopacket's normal decode boundary, which turns both decoder errors
	// and decoder panics on malformed questions into a DecodeFailure layer.
	// Calling DNS.DecodeFromBytes directly bypasses that protection.
	decoded := gopacket.NewPacket(payload, layers.LayerTypeDNS, gopacket.NoCopy)
	if decoded.ErrorLayer() != nil || decoded.Layer(layers.LayerTypeDNS) == nil {
		return nil
	}
	// Keep the existing canonical projection for both profiles. The shared
	// packet parser has different NS/PTR/SOA formatting, so using it here would
	// change event fields. The validated decode supplies the complete selecting
	// name view independently of the existing first-question metadata view.
	metadata := dnsToProto(r.dns.ParseRaw(payload))
	message := &completedDNSMessage{metadata: metadata, opcode: uint8(payload[2] >> 3 & 15)}
	if r.dnsQueries != nil {
		var valid bool
		message.question, message.questionCount, valid = dnsparser.QuestionIdentity(payload)
		if !valid {
			return nil
		}
	}
	if r.cfg.DNS == nil {
		return message
	}
	wire := decoded.Layer(layers.LayerTypeDNS).(*layers.DNS)
	domains := make([]string, 0, len(wire.Questions)+2*len(wire.Answers))
	add := func(name []byte) {
		if len(name) > 0 {
			domains = append(domains, strings.ToValidUTF8(string(name), "\uFFFD"))
		}
	}
	for _, q := range wire.Questions {
		add(q.Name)
	}
	for _, a := range wire.Answers {
		add(a.Name)
		if a.Type == layers.DNSTypeCNAME {
			add(a.CNAME)
		}
	}
	message.domains = domains
	return message
}

func (s *applicationStream) isDNSStream(hint string) bool {
	if s.runtime.cfg.DNS != nil {
		return s.runtime.configuredDNSFlow(s.tcpFlow)
	}
	return hint == "dns" || s.protocolHint == "dns" || s.runtime.isDNSPort(flowPort(s.tcpFlow.Src())) || s.runtime.isDNSPort(flowPort(s.tcpFlow.Dst()))
}

// RFC 1035 section 4.2.2 and RFC 7766 section 8 specify a two-octet message
// length that excludes the length field itself. Prefixes and messages may span
// TCP segments, and multiple messages may share a segment. The existing bounded
// assembler owns ordering, retransmission suppression, and capture provenance.
func (s *applicationStream) parseDNS() {
	if s.dnsFramingLost {
		s.consume(len(s.buffer))
		return
	}
	for len(s.buffer) >= 2 {
		length := int(binary.BigEndian.Uint16(s.buffer[:2]))
		end := length + 2 // The wire length bounds a single message to 65,535 bytes.
		if len(s.buffer) < end {
			return
		}
		message := s.runtime.completeDNSMessage(s.buffer[2:end])
		mark := s.contextThrough(end)
		s.consume(end)
		if message == nil {
			s.runtime.stats.Invalid++
			s.partial = true
			continue
		}
		s.emitDNS(mark, message)
	}
}
