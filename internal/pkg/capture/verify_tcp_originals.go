package capture

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type replayTCPPacket struct {
	packet gopacket.Packet
	tcp    *layers.TCP
}

func decodeReplayTCPPacket(raw []byte, link layers.LinkType) (replayTCPPacket, error) {
	view := packetview.DecodeOuter(raw, link)
	tcp, ok := view.Packet.TransportLayer().(*layers.TCP)
	if view.Status != packetview.Terminal || !ok || len(tcp.Payload) == 0 || tcp.RST {
		return replayTCPPacket{}, errors.New("TCP SIP original requires a complete native TCP payload")
	}
	netLayer := view.Packet.NetworkLayer()
	tcpLength := len(tcp.Contents) + len(tcp.Payload)
	switch ip := netLayer.(type) {
	case *layers.IPv4:
		if ip.Protocol != layers.IPProtocolTCP || ip.Flags&layers.IPv4MoreFragments != 0 || ip.FragOffset != 0 ||
			len(ip.Payload) != tcpLength || int(ip.Length) != len(ip.Contents)+tcpLength {
			return replayTCPPacket{}, errors.New("invalid native TCP IPv4 framing")
		}
	case *layers.IPv6:
		if ip.NextHeader != layers.IPProtocolTCP || len(ip.Payload) != tcpLength || int(ip.Length) != tcpLength {
			return replayTCPPacket{}, errors.New("invalid native TCP IPv6 framing")
		}
	default:
		return replayTCPPacket{}, errors.New("unsupported native TCP network framing")
	}

	// Ethernet can carry minimum-frame padding. The native IP extent must
	// own all other bytes. A raw-IP view has no separate padding.
	extent := len(netLayer.LayerContents()) + tcpLength
	for _, layer := range view.Packet.Layers() {
		if layer == netLayer {
			break
		}
		switch layer.(type) {
		case *layers.Ethernet, *layers.Dot1Q:
			extent += len(layer.LayerContents())
		default:
			return replayTCPPacket{}, errors.New("invalid native TCP link framing")
		}
	}
	if extent > len(raw) || extent < len(raw) && (link != layers.LinkTypeEthernet || len(raw) > 60) {
		return replayTCPPacket{}, errors.New("bytes beyond the native TCP frame")
	}
	return replayTCPPacket{packet: view.Packet, tcp: tcp}, nil
}

// OfflineTCPSIPOriginalRecordEligible allows a finite producer to keep its
// selected-message synthesis when the native record cannot be represented.
func OfflineTCPSIPOriginalRecordEligible(record *packetview.OriginalRecord, context offline.CaptureContext) bool {
	if record == nil || record.LinkType() != layers.LinkTypeEthernet {
		return false
	}
	ci := record.CaptureInfo()
	if ci.Timestamp.IsZero() || ci.CaptureLength != len(record.Data()) || ci.Length != ci.CaptureLength ||
		!validFragmentCaptureInfo(ci, true, context) {
		return false
	}
	_, err := decodeReplayTCPPacket(record.Data(), record.LinkType())
	return err == nil
}

// LiveTCPSIPOriginalRecordEligible allows a live producer to keep its
// selected SIP synthesis when an original falls outside the wire profile.
func LiveTCPSIPOriginalRecordEligible(record *packetview.OriginalRecord) bool {
	if record == nil || record.LinkType() != layers.LinkTypeEthernet {
		return false
	}
	ci := record.CaptureInfo()
	if ci.Timestamp.IsZero() || ci.CaptureLength != len(record.Data()) || ci.Length != ci.CaptureLength || ci.InterfaceIndex < 0 {
		return false
	}
	_, err := decodeReplayTCPPacket(record.Data(), record.LinkType())
	return err == nil
}

// VerifyOfflineTCPSIPOriginals proves that every full physical packet
// contributes only the selected logical message, then checks the completing
// file record. A nil group verifies the selected-message synthesis.
func VerifyOfflineTCPSIPOriginals(records []packetview.TCPOriginalRecord, logical []byte, provenance offline.PacketProvenance) (sip.Event, observationscope.Scope, error) {
	for _, record := range records {
		if record.FragmentCompletion.Known {
			return sip.Event{}, observationscope.Scope{}, errors.New("physical TCP fragments require the direct finite TCP SIP replay profile")
		}
	}
	return verifyOfflineTCPSIPOriginals(records, records, logical, provenance)
}

func verifyOfflineTCPSIPOriginals(records, segments []packetview.TCPOriginalRecord, logical []byte, provenance offline.PacketProvenance) (sip.Event, observationscope.Scope, error) {
	var noScope observationscope.Scope
	if !provenance.Derived || provenance.EffectiveCapture.Length != len(logical) || provenance.EffectiveCapture.CaptureLength != len(logical) {
		return sip.Event{}, noScope, errors.New("invalid derived TCP SIP representative")
	}
	for i, record := range records {
		if !validFragmentCaptureInfo(record.Capture, true, provenance.Context) {
			return sip.Event{}, noScope, fmt.Errorf("TCP SIP record %d has a time or length outside its file context", i)
		}
	}
	verified, err := verifyTCPSIPOriginals(segments, logical, provenance.EffectiveLinkType, provenance.OriginalLinkType, provenance.EffectiveCapture.Timestamp)
	if err != nil || len(records) == 0 {
		return verified.event, noScope, err
	}
	if verified.completion.PhysicalOrdinal != provenance.PhysicalOrdinal {
		return sip.Event{}, noScope, errors.New("physical TCP completion differs from its file provenance")
	}
	physical, expected := verified.completion.Capture, provenance.OriginalCapture
	if !physical.Timestamp.Equal(expected.Timestamp) || !physical.Timestamp.Equal(provenance.EffectiveCapture.Timestamp) ||
		physical.CaptureLength != expected.CaptureLength || physical.Length != expected.Length || physical.InterfaceIndex != expected.InterfaceIndex {
		return sip.Event{}, noScope, errors.New("physical TCP completion differs from its capture metadata")
	}
	return verified.event, verified.scope, nil
}

// VerifyLiveTCPSIPOriginals proves one logical Ethernet SIP message from
// complete native records and independently identifies its completing record.
func VerifyLiveTCPSIPOriginals(records []packetview.TCPOriginalRecord, logical []byte, capturedAt time.Time, completionOrdinal uint64) (sip.Event, observationscope.Scope, error) {
	for _, record := range records {
		if record.FragmentCompletion.Known {
			return sip.Event{}, observationscope.Scope{}, errors.New("physical TCP fragments require the direct live TCP SIP profile")
		}
	}
	return verifyLiveTCPSIPOriginals(records, records, logical, capturedAt, completionOrdinal)
}

func verifyLiveTCPSIPOriginals(records, segments []packetview.TCPOriginalRecord, logical []byte, capturedAt time.Time, completionOrdinal uint64) (sip.Event, observationscope.Scope, error) {
	var noScope observationscope.Scope
	if len(records) == 0 || capturedAt.IsZero() {
		return sip.Event{}, noScope, errors.New("live TCP SIP originals require physical records and an exact time")
	}
	for i, record := range records {
		ci := record.Capture
		if ci.CaptureLength != len(record.Data) || ci.Length != ci.CaptureLength || ci.Timestamp.IsZero() ||
			ci.InterfaceIndex < 0 || ci.InterfaceIndex != records[0].Capture.InterfaceIndex {
			return sip.Event{}, noScope, fmt.Errorf("invalid live TCP SIP capture information for record %d", i)
		}
	}
	verified, err := verifyTCPSIPOriginals(segments, logical, layers.LinkTypeEthernet, layers.LinkTypeEthernet, capturedAt)
	if err != nil {
		return sip.Event{}, noScope, err
	}
	if verified.completion.PhysicalOrdinal != completionOrdinal || !verified.completion.Capture.Timestamp.Equal(capturedAt) {
		return sip.Event{}, noScope, errors.New("live TCP completion differs from its capture metadata")
	}
	return verified.event, originalRecordScope(verified.scope, verified.representative), nil
}

type verifiedTCPSIP struct {
	event          sip.Event
	scope          observationscope.Scope
	completion     packetview.TCPOriginalRecord
	representative gopacket.Packet
}

func verifyTCPSIPOriginals(records []packetview.TCPOriginalRecord, logical []byte, logicalLink, originalLink layers.LinkType, capturedAt time.Time) (verifiedTCPSIP, error) {
	representative, err := decodeReplayTCPPacket(logical, logicalLink)
	if err != nil {
		return verifiedTCPSIP{}, err
	}
	tcp := representative.tcp
	netFlow, transportFlow := representative.packet.NetworkLayer().NetworkFlow(), tcp.TransportFlow()
	options := sip.ParseOptions{Timestamp: capturedAt, SourceIP: netFlow.Src().String(), DestinationIP: netFlow.Dst().String(), SourcePort: uint16(tcp.SrcPort), DestinationPort: uint16(tcp.DstPort)}
	event, err := parseExactReplaySIP(tcp.Payload, options)
	if err != nil || len(records) == 0 {
		return verifiedTCPSIP{event: event}, err
	}

	type segment struct {
		offset  int64
		payload []byte
		record  packetview.TCPOriginalRecord
		syn     bool
		fin     bool
	}
	segments := make([]segment, 0, len(records))
	var scope observationscope.Scope
	var anchor uint32
	for i, record := range records {
		physical, err := decodeReplayTCPPacket(record.Data, originalLink)
		if err != nil {
			return verifiedTCPSIP{}, fmt.Errorf("TCP SIP record %d: %w", i, err)
		}
		if physical.packet.NetworkLayer().NetworkFlow() != netFlow || physical.tcp.TransportFlow() != transportFlow {
			return verifiedTCPSIP{}, fmt.Errorf("TCP SIP record %d has a different directional tuple", i)
		}
		path, known := PacketEncapsulationScope(physical.packet)
		if !known || i > 0 && path != scope {
			return verifiedTCPSIP{}, fmt.Errorf("TCP SIP record %d has an inconsistent encapsulation scope", i)
		}
		seq := physical.tcp.Seq
		if physical.tcp.SYN {
			seq++
		}
		if i == 0 {
			anchor, scope = seq, path
		}
		segments = append(segments, segment{offset: int64(int32(seq - anchor)), payload: physical.tcp.Payload, record: record, syn: physical.tcp.SYN, fin: physical.tcp.FIN})
	}
	slices.SortFunc(segments, func(a, b segment) int { return cmp.Compare(a.offset, b.offset) })
	physicalSIP := make([]byte, 0, len(tcp.Payload))
	start := segments[0].offset
	for i, segment := range segments {
		if i != 0 && segment.syn || i != len(segments)-1 && segment.fin {
			return verifiedTCPSIP{}, errors.New("physical TCP coverage crosses a connection boundary")
		}
		if segment.offset-start != int64(len(physicalSIP)) || len(segment.payload) > sip.MaxMessageSize-len(physicalSIP) {
			return verifiedTCPSIP{}, errors.New("physical TCP coverage differs from the exact selected SIP message")
		}
		physicalSIP = append(physicalSIP, segment.payload...)
	}
	if !equalReplaySIP(physicalSIP, tcp.Payload) {
		return verifiedTCPSIP{}, errors.New("physical TCP coverage differs from the exact selected SIP message")
	}
	return verifiedTCPSIP{event: event, scope: scope, completion: segments[len(segments)-1].record, representative: representative.packet}, nil
}

// The native TCP reader normalizes the start-line terminator to CRLF. All
// other bytes, including every header and the body, must compare exactly.
func equalReplaySIP(physical, logical []byte) bool {
	if bytes.Equal(physical, logical) {
		return true
	}
	physicalEnd, logicalEnd := bytes.IndexByte(physical, '\n'), bytes.IndexByte(logical, '\n')
	return physicalEnd > 0 && logicalEnd > 0 && logical[logicalEnd-1] == '\r' &&
		bytes.Equal(bytes.TrimRight(physical[:physicalEnd], "\r"), logical[:logicalEnd-1]) &&
		bytes.Equal(physical[physicalEnd+1:], logical[logicalEnd+1:])
}

func parseExactReplaySIP(payload []byte, options sip.ParseOptions) (sip.Event, error) {
	var invalid = errors.New("derived TCP SIP payload is not one complete selected message")
	if len(payload) > sip.MaxMessageSize {
		return sip.Event{}, invalid
	}
	start, previousEnd := 0, 0
	for start < len(payload) {
		end := bytes.IndexByte(payload[start:], '\n')
		if end < 0 {
			break
		}
		end += start
		line := bytes.TrimSuffix(payload[start:end], []byte{'\r'})
		if start == 0 && !sip.IsStartLine(string(line)) {
			break
		}
		if len(line) == 0 {
			bodyStart := end + 1
			framed := payload
			// The common SIP parser prefers CRLF separators even if one
			// occurs later inside an LF-framed message body. Give it a
			// canonical first separator while keeping the body byte-exact.
			if !bytes.Equal(payload[previousEnd:bodyStart], []byte("\r\n\r\n")) {
				framed = make([]byte, 0, previousEnd+4+len(payload)-bodyStart)
				framed = append(framed, payload[:previousEnd]...)
				framed = append(framed, "\r\n\r\n"...)
				framed = append(framed, payload[bodyStart:]...)
			}
			event, err := sip.Parse(framed, options)
			_, hasLength := event.Headers["content-length"]
			bodyLen := len(payload) - bodyStart
			if err != nil || event.CallID == "" || len(event.Body) != bodyLen || bodyLen != 0 && !hasLength {
				return sip.Event{}, invalid
			}
			return event, nil
		}
		previousEnd = start + len(line)
		start = end + 1
	}
	return sip.Event{}, invalid
}
