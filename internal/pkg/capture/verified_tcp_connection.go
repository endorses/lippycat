package capture

import (
	"errors"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket/layers"
)

// TCPConnectionContribution contains the byte counts of one physical record.
// TCP flags are applied once per verified segment, at its first physical member.
type TCPConnectionContribution struct {
	Timestamp             time.Time
	IPBytes, PayloadBytes uint64
	SYN, ACK, FIN         bool
}

// VerifiedFiniteTCPConnection is the accounting projection of an exact SIP
// original group. It owns bounded metadata and exposes no captured bytes.
type VerifiedFiniteTCPConnection struct {
	scope                       observationscope.Scope
	records                     []TCPConnectionContribution
	sourceIP, destinationIP     string
	sourcePort, destinationPort uint16
}

func (c VerifiedFiniteTCPConnection) Scope() observationscope.Scope { return c.scope }
func (c VerifiedFiniteTCPConnection) Len() int                      { return len(c.records) }
func (c VerifiedFiniteTCPConnection) Record(index int) TCPConnectionContribution {
	return c.records[index]
}
func (c VerifiedFiniteTCPConnection) Endpoints() (sourceIP, destinationIP string, sourcePort, destinationPort uint16) {
	return c.sourceIP, c.destinationIP, c.sourcePort, c.destinationPort
}

// VerifyFiniteFragmentedTCPSIPConnection verifies every member before
// assigning any accounting contribution. The reconstructed transport headers
// identify continuation fragments and locate their physical application bytes.
func VerifyFiniteFragmentedTCPSIPConnection(records []packetview.TCPOriginalRecord, logical []byte, provenance offline.PacketProvenance) (VerifiedFiniteTCPConnection, error) {
	event, scope, segments, err := verifiedOfflineFragmentedTCPSIPOriginals(records, logical, provenance)
	if err != nil {
		return VerifiedFiniteTCPConnection{}, err
	}
	if len(segments) == 0 || !scope.Available() {
		return VerifiedFiniteTCPConnection{}, errors.New("TCP SIP connection requires complete physical coverage")
	}

	type segmentHeader struct {
		headerLength, payloadLength int
		firstMember                 bool
		syn, ack, fin               bool
	}
	headers := make(map[uint64]segmentHeader, len(segments))
	for _, segment := range segments {
		decoded, err := decodeReplayTCPPacket(segment.Data, layers.LinkTypeEthernet)
		if err != nil {
			return VerifiedFiniteTCPConnection{}, err
		}
		tcp := decoded.tcp
		headers[segment.PhysicalOrdinal] = segmentHeader{len(tcp.Contents), len(tcp.Payload), true, tcp.SYN, tcp.ACK, tcp.FIN}
	}
	facts := VerifiedFiniteTCPConnection{
		scope: scope, records: make([]TCPConnectionContribution, 0, len(records)),
		sourceIP: event.SourceIP, destinationIP: event.DestinationIP,
		sourcePort: event.SourcePort, destinationPort: event.DestinationPort,
	}
	for _, record := range records {
		ci := record.Capture
		if ci.Timestamp.IsZero() || ci.CaptureLength != len(record.Data) || ci.Length != ci.CaptureLength ||
			ci.InterfaceIndex != provenance.OriginalCapture.InterfaceIndex {
			return VerifiedFiniteTCPConnection{}, errors.New("TCP SIP connection requires complete records from its capture interface")
		}
		ordinal := record.PhysicalOrdinal
		if record.FragmentCompletion.Known {
			ordinal = record.FragmentCompletion.Ordinal
		}
		tcp, ok := headers[ordinal]
		if !ok {
			return VerifiedFiniteTCPConnection{}, errors.New("TCP SIP connection contributor lacks a segment")
		}
		ipBytes, start, end, err := tcpConnectionPhysicalExtent(record)
		if err != nil {
			return VerifiedFiniteTCPConnection{}, err
		}
		applicationBytes := min(end, tcp.headerLength+tcp.payloadLength) - max(start, tcp.headerLength)
		facts.records = append(facts.records, TCPConnectionContribution{
			Timestamp: record.Capture.Timestamp, IPBytes: uint64(ipBytes), PayloadBytes: uint64(max(0, applicationBytes)),
			SYN: tcp.firstMember && tcp.syn, ACK: tcp.firstMember && tcp.ack, FIN: tcp.firstMember && tcp.fin,
		})
		tcp.firstMember = false
		headers[ordinal] = tcp
	}
	return facts, nil
}

func tcpConnectionPhysicalExtent(record packetview.TCPOriginalRecord) (length, transportStart, transportEnd int, err error) {
	packet := packetview.DecodeOuter(record.Data, layers.LinkTypeEthernet).Packet
	switch ip := packet.NetworkLayer().(type) {
	case *layers.IPv4:
		start := int(ip.FragOffset) * 8
		return int(ip.Length), start, start + int(ip.Length) - len(ip.Contents), nil
	case *layers.IPv6:
		start, fragmentHeader := 0, 0
		if record.FragmentCompletion.Known {
			frag := outerIPv6FragmentLayer(packet)
			start, fragmentHeader = int(frag.FragmentOffset)*8, len(frag.Contents)
		}
		return len(ip.Contents) + int(ip.Length), start, start + int(ip.Length) - fragmentHeader, nil
	default:
		return 0, 0, 0, errors.New("TCP SIP connection contributor lacks an IPv4 or IPv6 extent")
	}
}
