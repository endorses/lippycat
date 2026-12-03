package eventanalysis

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
)

// The tap SIP result owns this group through one native envelope admission.
// Using the originals here leaves duplicate selection and PCAP ownership on
// the same logical envelope that the processor already accepted.
func (r *Runtime) observeNativeFileTCPOriginals(source Source, e *pipeline.PacketEnvelope) error {
	p, scope := e.Source.PacketProvenance, e.Source.ObservationScope
	argument, argumentKnown := scope.FileArgumentIndex()
	if p == nil || !p.Derived || p.Context.TimestampMissing || e.Original != nil || e.FragmentOriginals != nil ||
		p.SourcePath == "" || p.SourcePath != e.Source.InputFile || p.SourcePath != scope.InputFile() ||
		!argumentKnown || p.SourceIndex != argument || p.SourceIndex != e.Source.ArgumentIndex ||
		p.Context.LinkType != uint32(p.OriginalLinkType) || p.EffectiveLinkType != e.LinkType ||
		!p.EffectiveCapture.Timestamp.Equal(e.CaptureTime) {
		return fmt.Errorf("invalid native file TCP SIP original group")
	}
	if p.Context.Format == offline.CaptureFormatPCAPNG {
		section, sectionKnown := scope.FileSectionID()
		iface, ifaceKnown := scope.FileInterfaceID()
		if !sectionKnown || !ifaceKnown || section != p.Context.SectionID || iface != p.Context.InterfaceID || iface != e.Source.InterfaceIndex {
			return fmt.Errorf("native TCP SIP originals differ from their file interface")
		}
	}
	records, err := nativeTCPOriginalRecords(e, p.OriginalLinkType, p.OriginalCapture.InterfaceIndex, packetwire.MaxOfflineTCPOriginalRecords)
	if err != nil {
		return err
	}
	if len(e.TCPOriginalFragmentCompletions) != 0 {
		group, err := capture.VerifyFiniteFragmentedTCPSIPConnection(records, e.Data, *p)
		if err != nil {
			return fmt.Errorf("verify native file TCP SIP fragments: %w", err)
		}
		return r.observeNativeFragmentTCPConnection(source, e, group, clockdomain.Replay)
	}
	_, path, err := capture.VerifyOfflineTCPSIPOriginals(records, e.Data, *p)
	if err != nil {
		return fmt.Errorf("verify native file TCP SIP originals: %w", err)
	}
	return r.observeNativeTCPOriginalRecords(source, e, path)
}

func (r *Runtime) observeNativeLiveTCPOriginals(source Source, e *pipeline.PacketEnvelope) error {
	proof, scope := e.NativeLiveTCPProvenance, e.Source.ObservationScope
	if e.Source.PacketProvenance != nil || e.Source.InputFile != "" || scope.InputFile() != "" || e.Original != nil || e.FragmentOriginals != nil ||
		e.LinkType != layers.LinkTypeEthernet || proof.PolicyGeneration == 0 || proof.CaptureEpoch == "" || proof.CaptureEpoch != scope.CaptureEpoch() ||
		scope.InterfaceName() == "" || scope.InterfaceName() != e.Source.InterfaceName || len(e.TCPOriginals) == 0 {
		return fmt.Errorf("native live TCP SIP originals differ from their capture source")
	}
	if handle, known := scope.LiveHandleIndex(); known && handle != proof.HandleIndex {
		return fmt.Errorf("native live TCP SIP originals differ from their capture handle")
	}
	index := e.TCPOriginals[0].CaptureInfo().InterfaceIndex
	if id, known := scope.InterfaceIndex(); known && uint64(id) != uint64(index) || e.Source.InterfaceIndex != 0 && uint64(e.Source.InterfaceIndex) != uint64(index) {
		return fmt.Errorf("native live TCP SIP originals differ from their capture interface")
	}
	records, err := nativeTCPOriginalRecords(e, layers.LinkTypeEthernet, index, packetwire.MaxLiveTCPOriginalRecords)
	if err != nil {
		return err
	}
	if len(e.TCPOriginalFragmentCompletions) != 0 {
		group, err := capture.VerifyLiveFragmentedTCPSIPConnection(records, e.Data, e.CaptureTime, proof.CompletionOrdinal)
		if err != nil {
			return fmt.Errorf("verify native live TCP SIP fragments: %w", err)
		}
		return r.observeNativeFragmentTCPConnection(source, e, group, clockdomain.Live)
	}
	_, checked, err := capture.VerifyLiveTCPSIPOriginals(records, e.Data, e.CaptureTime, proof.CompletionOrdinal)
	if err != nil {
		return fmt.Errorf("verify native live TCP SIP originals: %w", err)
	}
	path, known := checked.Encapsulation()
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: known, Layers: path})
	if err != nil {
		return err
	}
	return r.observeNativeTCPOriginalRecords(source, e, prefix)
}

func nativeTCPOriginalRecords(e *pipeline.PacketEnvelope, link layers.LinkType, interfaceIndex, limit int) ([]packetview.TCPOriginalRecord, error) {
	membership := e.TCPOriginalFragmentCompletions
	if len(e.TCPOriginals) == 0 || len(e.TCPOriginals) > limit || len(e.TCPOriginalOrdinals) != len(e.TCPOriginals) ||
		len(membership) != 0 && len(membership) != len(e.TCPOriginals) {
		return nil, fmt.Errorf("invalid native TCP SIP original group")
	}
	records := make([]packetview.TCPOriginalRecord, len(e.TCPOriginals))
	var fragmented bool
	for i, original := range e.TCPOriginals {
		ordinal, ci := e.TCPOriginalOrdinals[i], original.CaptureInfo()
		if original == nil || original.LinkType() != link || len(original.Recipe().Steps) != 0 ||
			ci.Timestamp.IsZero() || ci.CaptureLength != ci.Length || ci.InterfaceIndex != interfaceIndex ||
			i > 0 && ordinal <= records[i-1].PhysicalOrdinal {
			return nil, fmt.Errorf("native TCP SIP originals require complete records in physical order")
		}
		records[i] = packetview.TCPOriginalRecord{Data: original.Data(), Capture: ci, PhysicalOrdinal: ordinal}
		if len(membership) != 0 {
			records[i].FragmentCompletion = membership[i]
			fragmented = fragmented || membership[i].Known
		}
	}
	if len(membership) != 0 && !fragmented {
		return nil, fmt.Errorf("native TCP SIP fragment directory requires an original fragment")
	}
	return records, nil
}

func nativeTCPOriginalSource(source Source, e *pipeline.PacketEnvelope) Source {
	if source.NodeID == "" {
		source.NodeID = e.Source.NodeID
	}
	if source.CaptureSource == "" {
		source.CaptureSource = e.Source.NodeID
	}
	if source.ProducerSessionID == "" {
		source.ProducerSessionID = e.Source.ProducerSessionID
	}
	if source.CaptureEpoch == "" {
		source.CaptureEpoch = e.Source.CaptureEpoch
	}
	if len(e.MatchedFilterIDs) != 0 {
		source.CaptureScope = events.CaptureScopeFiltered
	}
	return source
}

func (r *Runtime) observeNativeFragmentTCPConnection(source Source, e *pipeline.PacketEnvelope, group capture.VerifiedTCPConnection, domain clockdomain.Domain) error {
	if e.Source.NativeEncapsulationScope.Available() && group.Scope() != e.Source.NativeEncapsulationScope {
		return fmt.Errorf("native TCP SIP fragments differ from the selected encapsulation")
	}
	source = nativeTCPOriginalSource(source, e)
	if !source.ObservationScope.Available() {
		source.ObservationScope = e.Source.ObservationScope
	}
	if source.ObservationScope != e.Source.ObservationScope {
		return fmt.Errorf("native TCP SIP fragments differ from the selected capture scope")
	}
	if source.InterfaceName == "" {
		source.InterfaceName = e.Source.InterfaceName
	}
	if source.InputFile == "" {
		source.InputFile = e.Source.InputFile
	}
	if source.InterfaceIndex == 0 {
		source.InterfaceIndex = e.Source.InterfaceIndex
	}
	if source.CaptureScope == "" {
		source.CaptureScope = events.CaptureScopeFull
	}
	return r.observeSelectedTCPConnectionLocked(source, group, e.Source.ObservationTime, e.Source.ObservationTimeKnown, domain, true)
}

func (r *Runtime) observeNativeTCPOriginalRecords(source Source, e *pipeline.PacketEnvelope, path observationscope.Scope) error {
	if e.Source.NativeEncapsulationScope.Available() && path != e.Source.NativeEncapsulationScope {
		return fmt.Errorf("native TCP SIP originals differ from the selected encapsulation")
	}
	source = nativeTCPOriginalSource(source, e)
	for _, original := range e.TCPOriginals {
		packet := packetview.DecodeOuter(original.Data(), original.LinkType()).Packet
		packet.Metadata().CaptureInfo = original.CaptureInfo()
		info := capture.PacketInfo{
			Packet: packet, LinkType: original.LinkType(), Original: original, Interface: e.Source.InterfaceName,
			SourcePath: e.Source.InputFile, SourceIndex: e.Source.ArgumentIndex, SourceInterfaceID: e.Source.InterfaceIndex,
			ObservationScope: e.Source.ObservationScope, NativeEncapsulationScope: path,
			ObservationTime: e.Source.ObservationTime, ObservationTimeKnown: e.Source.ObservationTimeKnown,
		}
		if err := r.observePacketLocked(source, info, false, nil); err != nil {
			return err
		}
	}
	return nil
}
