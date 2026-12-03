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
	original := info.OriginalRecord()
	// An intact native original or a file record can explicitly declare DLT_NULL.
	// Packet-only callbacks can omit framing and still need legacy inference.
	intactNULL := linkType == layers.LinkTypeNull && original != nil && original.LinkType() == layers.LinkTypeNull && len(original.Recipe().Steps) == 0
	if linkType == 0 && info.Provenance == nil && !intactNULL && info.Packet != nil {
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
	e.SelectionRevalidationOpaque = info.SelectionRevalidationOpaque
	e.Original = original
	e.FragmentOriginals = info.FragmentOriginalRecords()
	e.TCPOriginals = info.TCPOriginals
	e.TCPOriginalOrdinals = info.TCPOriginalOrdinals
	e.TCPOriginalFragmentCompletions = info.TCPOriginalFragmentCompletions
	scope := info.ObservationScope
	if !scope.Available() {
		scope = capture.PacketObservationScope(info.Packet)
	}
	interfaceIndex := capture.CaptureInterfaceIndex(info.Packet)
	if sourceKind == pipeline.SourcePCAPReplay {
		// Packet-only callbacks retain scoped file facts, but cannot recover a
		// physical ordinal or locator. A supplied path/provenance establishes
		// explicit record indices; zero is a valid supplied value.
		if info.SourcePath == "" && info.Provenance == nil {
			if index, known := scope.FileArgumentIndex(); known {
				info.SourceIndex = index
			}
			if index, known := scope.FileInterfaceID(); known {
				info.SourceInterfaceID = index
			}
		}
		if info.SourcePath == "" {
			info.SourcePath = scope.InputFile()
		}
		interfaceIndex = info.SourceInterfaceID
	}
	e.RADIUS = info.RADIUS.Clone()
	e.Source = pipeline.SourceProvenance{ObservationTime: info.ObservationTime, ObservationTimeKnown: info.ObservationTimeKnown, ObservationScope: scope, Kind: sourceKind, InterfaceName: info.Interface, InputFile: info.SourcePath, InterfaceIndex: interfaceIndex, ArgumentIndex: info.SourceIndex, LogicalSequence: info.SourceSequence, PacketProvenance: info.Provenance}
	e.Source.NativeEncapsulationScope = info.NativeEncapsulationScope
	if !e.Source.NativeEncapsulationScope.Available() {
		if prefix, checked := capture.PacketEncapsulationScope(info.Packet); checked {
			e.Source.NativeEncapsulationScope = prefix
		}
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
	info := capture.PacketInfo{NativeEncapsulationScope: e.Source.NativeEncapsulationScope, ObservationTime: e.Source.ObservationTime, ObservationTimeKnown: e.Source.ObservationTimeKnown, Original: e.Original, FragmentOriginals: e.FragmentOriginals, ObservationScope: e.Source.ObservationScope, RADIUS: e.RADIUS.Clone(), Packet: e.Packet(), LinkType: e.LinkType, Interface: e.Source.InterfaceName, SourcePath: e.Source.InputFile, SourceIndex: e.Source.ArgumentIndex, SourceSequence: e.Source.LogicalSequence, Provenance: e.Source.PacketProvenance}
	info.SelectionRevalidationOpaque = e.SelectionRevalidationOpaque
	info.TCPOriginals = e.TCPOriginals
	info.TCPOriginalOrdinals = e.TCPOriginalOrdinals
	info.TCPOriginalFragmentCompletions = e.TCPOriginalFragmentCompletions
	if !info.ObservationScope.Available() {
		info.ObservationScope = capture.PacketObservationScope(info.Packet)
	}
	if e.Source.Kind == pipeline.SourcePCAPReplay {
		info.SourceInterfaceID = e.Source.InterfaceIndex
	} else if e.Source.PacketProvenance != nil {
		info.SourceInterfaceID = e.Source.PacketProvenance.Context.InterfaceID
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
