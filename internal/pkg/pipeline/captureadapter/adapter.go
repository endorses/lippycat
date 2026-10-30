// Package captureadapter adapts local capture records to pipeline envelopes.
package captureadapter

import (
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
)

// FromPacketInfo converts a local capture record with explicit source
// provenance. Callers replaying a PCAP must pass SourcePCAPReplay so replay and
// live packets do not become indistinguishable after normalization.
func FromPacketInfo(info capture.PacketInfo, kind ...pipeline.SourceKind) *pipeline.PacketEnvelope {
	e := &pipeline.PacketEnvelope{}
	ResetFromPacketInfo(e, info, kind...)
	return e
}

// ResetFromPacketInfo is the synchronous borrowed-envelope counterpart of
// FromPacketInfo. Previous consumers must finish before the envelope is reset.
func ResetFromPacketInfo(e *pipeline.PacketEnvelope, info capture.PacketInfo, kind ...pipeline.SourceKind) {
	sourceKind := pipeline.SourceLiveCapture
	if len(kind) != 0 {
		sourceKind = kind[0]
	}
	linkType := info.LinkType
	if linkType == 0 && info.Packet != nil {
		switch {
		case info.Packet.Layer(layers.LayerTypeEthernet) != nil:
			linkType = layers.LinkTypeEthernet
		case info.Packet.Layer(layers.LayerTypeLinuxSLL2) != nil:
			linkType = layers.LinkTypeLinuxSLL2
		case info.Packet.Layer(layers.LayerTypeLinuxSLL) != nil:
			linkType = layers.LinkTypeLinuxSLL
		case info.Packet.Layer(layers.LayerTypeIPv4) != nil || info.Packet.Layer(layers.LayerTypeIPv6) != nil:
			linkType = layers.LinkTypeRaw
		}
	}
	e.ResetDecodedPacket(info.Packet, linkType)
	interfaceIndex := capture.CaptureInterfaceIndex(info.Packet)
	if sourceKind == pipeline.SourcePCAPReplay {
		interfaceIndex = info.SourceInterfaceID
	}
	e.RADIUS = info.RADIUS.Clone()
	e.Source = pipeline.SourceProvenance{ObservationScope: info.ObservationScope, Kind: sourceKind, InterfaceName: info.Interface, InputFile: info.SourcePath, InterfaceIndex: interfaceIndex, ArgumentIndex: info.SourceIndex, LogicalSequence: info.SourceSequence, PacketProvenance: info.Provenance}
	if !e.Source.ObservationScope.Available() {
		e.Source.ObservationScope = capture.PacketObservationScope(info.Packet)
	}
	e.Source.CapturePolicyGeneration = capture.CapturePolicyGeneration(info.Packet)
}

// ToPacketInfo converts an envelope back to the existing local capture record.
// Capture metadata is restored on the decoded packet rather than replaced with
// processing time.
func ToPacketInfo(e *pipeline.PacketEnvelope) capture.PacketInfo {
	if e == nil {
		return capture.PacketInfo{}
	}
	info := capture.PacketInfo{ObservationScope: e.Source.ObservationScope, RADIUS: e.RADIUS.Clone(), Packet: e.Packet(), LinkType: e.LinkType, Interface: e.Source.InterfaceName, SourcePath: e.Source.InputFile, SourceIndex: e.Source.ArgumentIndex, SourceSequence: e.Source.LogicalSequence, Provenance: e.Source.PacketProvenance}
	if !info.ObservationScope.Available() {
		info.ObservationScope = capture.PacketObservationScope(info.Packet)
	}
	if e.Source.Kind == pipeline.SourcePCAPReplay {
		info.SourceInterfaceID = e.Source.InterfaceIndex
	}
	return info
}

// ForEach normalizes a local capture stream at its ingress boundary and invokes
// consume synchronously, preserving channel order and backpressure semantics.
func ForEach(in <-chan capture.PacketInfo, kind pipeline.SourceKind, consume func(*pipeline.PacketEnvelope)) {
	for info := range in {
		consume(FromPacketInfo(info, kind))
	}
}
