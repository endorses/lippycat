package capture

import (
	"errors"
	"time"

	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/google/gopacket/layers"
)

// TCPConnectionContribution contains the byte counts of one physical record.
// TCP flags are applied once per verified segment, at its first physical member.
type TCPConnectionContribution struct {
	Timestamp             time.Time
	IPBytes, PayloadBytes uint64
	SYN, ACK, FIN         bool
}

// VerifiedTCPConnection is the accounting projection of an exact SIP
// original group. It owns bounded metadata and exposes no captured bytes.
type VerifiedTCPConnection struct {
	scope                       observationscope.Scope
	records                     []TCPConnectionContribution
	sourceIP, destinationIP     string
	sourcePort, destinationPort uint16
	live                        bool
}

func (c VerifiedTCPConnection) Scope() observationscope.Scope { return c.scope }
func (c VerifiedTCPConnection) Len() int                      { return len(c.records) }
func (c VerifiedTCPConnection) Live() bool                    { return c.live }
func (c VerifiedTCPConnection) Record(index int) TCPConnectionContribution {
	return c.records[index]
}
func (c VerifiedTCPConnection) Endpoints() (sourceIP, destinationIP string, sourcePort, destinationPort uint16) {
	return c.sourceIP, c.destinationIP, c.sourcePort, c.destinationPort
}

// VerifyFiniteFragmentedTCPSIPConnection verifies every member before
// assigning any accounting contribution. The reconstructed transport headers
// identify continuation fragments and locate their physical application bytes.
func VerifyFiniteFragmentedTCPSIPConnection(records []packetview.TCPOriginalRecord, logical []byte, provenance offline.PacketProvenance) (VerifiedTCPConnection, error) {
	event, scope, segments, err := verifiedOfflineFragmentedTCPSIPOriginals(records, logical, provenance)
	if err != nil {
		return VerifiedTCPConnection{}, err
	}
	return verifyTCPConnectionContributions(records, segments, event, scope, provenance.OriginalCapture.InterfaceIndex, false)
}

// VerifyLiveFragmentedTCPSIPConnection verifies one capture handle's exact
// native SIP group. Live generation and authority remain the caller's checks.
func VerifyLiveFragmentedTCPSIPConnection(records []packetview.TCPOriginalRecord, logical []byte, capturedAt time.Time, completionOrdinal uint64) (VerifiedTCPConnection, error) {
	event, scope, segments, err := verifiedLiveFragmentedTCPSIPOriginals(records, logical, capturedAt, completionOrdinal)
	if err != nil {
		return VerifiedTCPConnection{}, err
	}
	path, known := scope.Encapsulation()
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: known, Layers: path})
	if err != nil {
		return VerifiedTCPConnection{}, err
	}
	return verifyTCPConnectionContributions(records, segments, event, prefix, records[0].Capture.InterfaceIndex, true)
}

func verifyTCPConnectionContributions(records, segments []packetview.TCPOriginalRecord, event sip.Event, scope observationscope.Scope, interfaceIndex int, live bool) (VerifiedTCPConnection, error) {
	if len(segments) == 0 || !scope.Available() {
		return VerifiedTCPConnection{}, errors.New("TCP SIP connection requires complete physical coverage")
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
			return VerifiedTCPConnection{}, err
		}
		tcp := decoded.tcp
		headers[segment.PhysicalOrdinal] = segmentHeader{len(tcp.Contents), len(tcp.Payload), true, tcp.SYN, tcp.ACK, tcp.FIN}
	}
	facts := VerifiedTCPConnection{
		scope: scope, records: make([]TCPConnectionContribution, 0, len(records)),
		sourceIP: event.SourceIP, destinationIP: event.DestinationIP,
		sourcePort: event.SourcePort, destinationPort: event.DestinationPort,
		live: live,
	}
	for _, record := range records {
		ci := record.Capture
		if ci.Timestamp.IsZero() || ci.CaptureLength != len(record.Data) || ci.Length != ci.CaptureLength ||
			ci.InterfaceIndex != interfaceIndex {
			return VerifiedTCPConnection{}, errors.New("TCP SIP connection requires complete records from its capture interface")
		}
		ordinal := record.PhysicalOrdinal
		if record.FragmentCompletion.Known {
			ordinal = record.FragmentCompletion.Ordinal
		}
		tcp, ok := headers[ordinal]
		if !ok {
			return VerifiedTCPConnection{}, errors.New("TCP SIP connection contributor lacks a segment")
		}
		ipBytes, start, end, err := tcpConnectionPhysicalExtent(record)
		if err != nil {
			return VerifiedTCPConnection{}, err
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
