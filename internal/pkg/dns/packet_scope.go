package dns

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func queryPacketPrefix(packet gopacket.Packet) (observationscope.Scope, bool) {
	return capture.PacketEncapsulationScope(packet)
}
func queryNamespace(scope, prefix observationscope.Scope) string {
	key := []byte("dns-capture-v1\x00")
	for _, part := range []string{scope.LocalKey(), prefix.LocalKey()} {
		key = binary.BigEndian.AppendUint32(key, uint32(len(part)))
		key = append(key, part...)
	}
	return string(key)
}
func queryNamespaceWorkspace(scope, prefix observationscope.Scope) uint64 {
	// Each LocalKey has at most128 fixed bytes; replacement append backing and
	// string conversion coexist with the final length-delimited namespace.
	return uint64(scope.RetainedTextBytes()+prefix.RetainedTextBytes()+256) * 4
}

// The ingress mutex serializes this precharged workspace, including refusals
// when all remaining capacity belongs to originals, pages, or detached leases.
// Scope representability supplies the bound; no new resource default is chosen.
func dnsPacketNamespaceScratch() uint64 {
	text := 5*observationscope.MaxIdentifierBytes + 2*observationscope.MaxEncapsulationBytes + 256
	return uint64(text)*8 + 2*uint64(unsafe.Sizeof(observationscope.Facts{})) + 2*uint64(observationscope.MaxEncapsulationLayers)*uint64(unsafe.Sizeof(observationscope.Layer{})) + uint64(unsafe.Sizeof(dnsTCPContext{}))
}

// captureContext independently validates the physical namespace before it can
// authorize reconstruction or correlation. A validated UDP datagram can still
// supply its own selection evidence when source identity is unavailable.
func (p *PacketProcessor) captureContext(info capture.PacketInfo) (dnsTCPContext, bool) {
	context, valid := packetCaptureContext(info)
	context.retention, context.retentionKnown = p.now, p.nowKnown
	return context, valid
}

func packetCaptureContext(info capture.PacketInfo) (dnsTCPContext, bool) {
	packet := info.Packet
	if packet == nil || packet.NetworkLayer() == nil || packet.Metadata() == nil {
		return dnsTCPContext{}, false
	}
	flow := packet.NetworkLayer().NetworkFlow()
	if _, ok := netip.AddrFromSlice(flow.Src().Raw()); !ok {
		return dnsTCPContext{}, false
	}
	if _, ok := netip.AddrFromSlice(flow.Dst().Raw()); !ok {
		return dnsTCPContext{}, false
	}
	if packet.Metadata().Truncated || packet.Metadata().CaptureLength < packet.Metadata().Length {
		return dnsTCPContext{}, false
	}
	transport := packet.TransportLayer()
	var parent gopacket.Layer
	complete := false
	for _, layer := range packet.Layers() {
		if ip, ok := layer.(*layers.IPv4); ok && (ip.FragOffset != 0 || ip.Flags&layers.IPv4MoreFragments != 0) {
			return dnsTCPContext{}, false
		}
		if layer.LayerType() == layers.LayerTypeIPv6Fragment {
			return dnsTCPContext{}, false
		}
		if layer == transport {
			complete = parent != nil && len(parent.LayerPayload()) == len(layer.LayerContents())+len(layer.LayerPayload())
			break
		}
		parent = layer
	}
	if !complete {
		return dnsTCPContext{}, false
	}
	scope := info.ObservationScope
	stamp := capture.PacketObservationScope(packet)
	if scope.Available() && stamp.Available() && scope != stamp {
		return dnsTCPContext{}, false
	}
	if !scope.Available() {
		scope = stamp
	}
	facts := scope.Facts()
	if facts.InterfaceName != "" && info.Interface != "" && facts.InterfaceName != info.Interface {
		return dnsTCPContext{}, false
	}
	if facts.InputFile != "" && info.SourcePath != "" && facts.InputFile != info.SourcePath {
		return dnsTCPContext{}, false
	}
	if facts.InterfaceName == "" {
		facts.InterfaceName = info.Interface
	}
	if facts.InputFile == "" {
		facts.InputFile = info.SourcePath
	}
	scope, err := observationscope.New(facts)
	if err != nil {
		return dnsTCPContext{}, false
	}
	prefix, known := queryPacketPrefix(packet)
	if !known || info.NativeEncapsulationScope.Available() && info.NativeEncapsulationScope != prefix {
		return dnsTCPContext{}, false
	}
	namespace := ""
	if knownQueryScope(scope) {
		namespace = string(binary.BigEndian.AppendUint64([]byte(queryNamespace(scope, prefix)), capture.CapturePolicyGeneration(packet)))
	}
	ci := packet.Metadata().CaptureInfo
	ci.AncillaryData = nil
	return dnsTCPContext{ci: ci, scope: scope, prefix: prefix, namespace: namespace, physicalKnown: packetPhysicalKnown(info)}, true
}
