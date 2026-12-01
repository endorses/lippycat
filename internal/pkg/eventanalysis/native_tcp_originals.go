package eventanalysis

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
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
		!p.EffectiveCapture.Timestamp.Equal(e.CaptureTime) ||
		len(e.TCPOriginals) == 0 || len(e.TCPOriginals) > packetwire.MaxOfflineTCPOriginalRecords ||
		len(e.TCPOriginalOrdinals) != len(e.TCPOriginals) || len(e.TCPOriginalFragmentCompletions) != 0 {
		return fmt.Errorf("invalid native file TCP SIP original group")
	}
	if p.Context.Format == offline.CaptureFormatPCAPNG {
		section, sectionKnown := scope.FileSectionID()
		iface, ifaceKnown := scope.FileInterfaceID()
		if !sectionKnown || !ifaceKnown || section != p.Context.SectionID || iface != p.Context.InterfaceID || iface != e.Source.InterfaceIndex {
			return fmt.Errorf("native TCP SIP originals differ from their file interface")
		}
	}
	records := make([]packetview.TCPOriginalRecord, len(e.TCPOriginals))
	for i, original := range e.TCPOriginals {
		ordinal, ci := e.TCPOriginalOrdinals[i], original.CaptureInfo()
		if original == nil || original.LinkType() != p.OriginalLinkType || len(original.Recipe().Steps) != 0 ||
			ci.Timestamp.IsZero() || ci.CaptureLength != ci.Length || ci.InterfaceIndex != p.OriginalCapture.InterfaceIndex ||
			i > 0 && ordinal <= records[i-1].PhysicalOrdinal {
			return fmt.Errorf("native TCP SIP originals require complete records in physical order")
		}
		records[i] = packetview.TCPOriginalRecord{Data: original.Data(), Capture: ci, PhysicalOrdinal: ordinal}
	}
	_, path, err := capture.VerifyOfflineTCPSIPOriginals(records, e.Data, *p)
	if err != nil {
		return fmt.Errorf("verify native file TCP SIP originals: %w", err)
	}
	if e.Source.NativeEncapsulationScope.Available() && path != e.Source.NativeEncapsulationScope {
		return fmt.Errorf("native TCP SIP originals differ from the selected encapsulation")
	}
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
	for _, original := range e.TCPOriginals {
		packet := packetview.DecodeOuter(original.Data(), original.LinkType()).Packet
		packet.Metadata().CaptureInfo = original.CaptureInfo()
		info := capture.PacketInfo{
			Packet: packet, LinkType: original.LinkType(), Original: original, Interface: e.Source.InterfaceName,
			SourcePath: p.SourcePath, SourceIndex: p.SourceIndex, SourceInterfaceID: e.Source.InterfaceIndex,
			ObservationScope: scope, NativeEncapsulationScope: path,
			ObservationTime: e.Source.ObservationTime, ObservationTimeKnown: e.Source.ObservationTimeKnown,
		}
		if err := r.observePacketLocked(source, info, false); err != nil {
			return err
		}
	}
	return nil
}
