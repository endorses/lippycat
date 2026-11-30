package voip

import (
	"math"
	"net"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// buildSIPPacketInfo synthesizes a capture.PacketInfo carrying a single
// reassembled SIP message as the application payload of a well-formed
// Ethernet/IP/TCP packet using the connection's real 5-tuple.
//
// This is used by all TCP SIP handlers (local, tap and hunter) so that each
// reassembled SIP message on a persistent connection is an independently
// matchable + forwardable unit: matching and forwarding operate on THIS
// message rather than on the first raw packet buffered for the whole flow.
//
// The IP addresses come from the network-layer flow (netFlow), which is robust
// for both IPv4 and IPv6; the ports are parsed from the "IP:port" endpoint
// strings. Returns ok=false if the endpoints/addresses cannot be resolved or
// serialization fails.
func buildSIPPacketInfo(sipMessage []byte, srcEndpoint, dstEndpoint string, netFlow gopacket.Flow, ts time.Time) (capture.PacketInfo, bool) {
	return buildSIPPacketInfoWithLink(sipMessage, srcEndpoint, dstEndpoint, netFlow, ts, layers.LinkTypeEthernet)
}

func buildSIPPacketInfoWithLink(sipMessage []byte, srcEndpoint, dstEndpoint string, netFlow gopacket.Flow, ts time.Time, link layers.LinkType) (capture.PacketInfo, bool) {
	srcIP := net.IP(netFlow.Src().Raw())
	dstIP := net.IP(netFlow.Dst().Raw())
	if len(srcIP) == 0 || len(dstIP) == 0 {
		return capture.PacketInfo{}, false
	}

	srcPort, ok1 := endpointPort(srcEndpoint)
	dstPort, ok2 := endpointPort(dstEndpoint)
	if !ok1 || !ok2 {
		return capture.PacketInfo{}, false
	}

	isIPv6 := srcIP.To4() == nil

	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(srcPort),
		DstPort: layers.TCPPort(dstPort),
		Seq:     1,
		Ack:     1,
		PSH:     true,
		ACK:     true,
		Window:  65535,
	}

	var netLayer gopacket.SerializableLayer
	if isIPv6 {
		ip6 := &layers.IPv6{
			Version:    6,
			SrcIP:      srcIP,
			DstIP:      dstIP,
			HopLimit:   64,
			NextHeader: layers.IPProtocolTCP,
		}
		_ = tcp.SetNetworkLayerForChecksum(ip6)
		netLayer = ip6
	} else {
		ip4 := &layers.IPv4{
			Version:  4,
			TTL:      64,
			SrcIP:    srcIP,
			DstIP:    dstIP,
			Protocol: layers.IPProtocolTCP,
		}
		_ = tcp.SetNetworkLayerForChecksum(ip4)
		netLayer = ip4
	}

	headerBytes := 20 + 20
	if isIPv6 {
		headerBytes += 20
	}
	serialized := [...]gopacket.SerializableLayer{nil, netLayer, tcp, gopacket.Payload(sipMessage)}
	first := 1
	appendBytes := 0
	if link == layers.LinkTypeEthernet {
		eth := &layers.Ethernet{
			SrcMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 0},
			DstMAC:       net.HardwareAddr{0, 0, 0, 0, 0, 0},
			EthernetType: layers.EthernetTypeIPv4,
		}
		if isIPv6 {
			eth.EthernetType = layers.EthernetTypeIPv6
		}
		serialized[0], first = eth, 0
		headerBytes += 14
		appendBytes = max(60-headerBytes-len(sipMessage), 0)
	}
	prependBytes := headerBytes + len(sipMessage)
	// gopacket.Payload.SerializeTo also prepends; reserve the entire frame
	// before serialization so none of the layer writes grows the backing array.
	buf := gopacket.NewSerializeBufferExpectedSize(prependBytes, appendBytes)
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, serialized[first:]...); err != nil {
		logger.Debug("Failed to synthesize SIP packet for TCP forwarding", "error", err)
		return capture.PacketInfo{}, false
	}

	raw := buf.Bytes()
	pkt := gopacket.NewPacket(raw, link, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
	pkt.Metadata().CaptureInfo = gopacket.CaptureInfo{
		Timestamp:     ts,
		CaptureLength: len(raw),
		Length:        len(raw),
	}
	return capture.PacketInfo{
		LinkType: link,
		Packet:   pkt,
	}, true
}

// endpointPort extracts the port from an "IP:port" endpoint string. The IP part
// may itself contain colons (IPv6, e.g. "2001:db8::1:5060" or "[2001:db8::1]:5060"),
// so the port is taken as the segment after the LAST colon.
func endpointPort(endpoint string) (uint16, bool) {
	idx := strings.LastIndex(endpoint, ":")
	if idx <= 0 || idx == len(endpoint)-1 {
		return 0, false
	}
	p, err := strconv.ParseUint(endpoint[idx+1:], 10, 16)
	if err != nil {
		return 0, false
	}
	return uint16(p), true
}

// The lazy packet descriptor is library-private; derive its concrete size once
// from an empty schema instance, before any producer-owned synthesis occurs.
var synthesizedPacketDescriptorBytes = uint64(reflect.TypeOf(gopacket.NewPacket(nil, layers.LinkTypeEthernet, gopacket.Lazy)).Elem().Size())

func reserveSIPPacket(owner *sipretention.Owner, payload []byte, flow gopacket.Flow, prefixes ...observationscope.Scope) (*sipretention.Lease, error) {
	if owner == nil {
		return nil, nil
	}
	header := 14 + 20 + 20
	if net.IP(flow.Src().Raw()).To4() == nil {
		header += 20
	}
	frame := header + len(payload)
	if frame < 60 {
		frame = 60
	}
	// Serialization and lazy decoding each construct their own layer values;
	// the immutable packet aliases the single preallocated serializer array.
	metadata := synthesizedPacketDescriptorBytes + 2*(uint64(unsafe.Sizeof(layers.Ethernet{}))+uint64(unsafe.Sizeof(layers.IPv4{}))+uint64(unsafe.Sizeof(layers.IPv6{}))+uint64(unsafe.Sizeof(layers.TCP{}))) + uint64(unsafe.Sizeof(capture.PacketInfo{})) + uint64(unsafe.Sizeof(gopacket.Payload{})) + uint64(unsafe.Sizeof(offline.PacketProvenance{})) + uint64(unsafe.Sizeof(pipeline.PacketEnvelope{})) + 128
	for _, prefix := range prefixes {
		if !prefix.Available() {
			continue
		}
		annotation, ok := capture.DerivedEncapsulationRetentionBytes(prefix)
		// PacketInfo and the envelope retain their own immutable prefix references.
		text := uint64(prefix.RetainedTextBytes())
		if !ok || text > (math.MaxUint64-annotation)/2 || annotation+2*text > math.MaxUint64-metadata {
			return nil, sipretention.ErrTooLarge
		}
		metadata += annotation + 2*text
	}
	return owner.TryReserve(uint64(frame), metadata)
}
