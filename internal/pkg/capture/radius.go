package capture

import (
	"bytes"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// ObserveRADIUS applies native validation and scoped transaction association
// before positive selection so that unmatched requests still compete.
func ObserveRADIUS(owner *radius.CaptureProcessor, info PacketInfo, matcher radius.ObservationMatcher) *radius.Observation {
	if owner == nil || info.Packet == nil {
		return nil
	}
	domain := ExpiryClockDomain(info)
	namespace := RADIUSAssociationNamespace(info)
	if info.Provenance != nil && info.Provenance.Context.TimestampMissing {
		return owner.ProcessUnclockedDomain(domain, info.Packet, info.LinkType, info.Interface, matcher, namespace)
	}
	if domain == clockdomain.Live {
		scope := info.ObservationScope
		if !scope.Available() {
			scope = PacketObservationScope(info.Packet)
		}
		explicit := !info.Packet.Metadata().Timestamp.IsZero() || info.ObservationTimeKnown
		return owner.ProcessLiveCapture(info.Packet, info.LinkType, info.Interface, matcher, scope.CaptureEpoch(), explicit, namespace)
	}
	return owner.ProcessDomain(domain, info.Packet, info.LinkType, info.Interface, matcher, namespace)
}

// RADIUSDisplay decodes a packet for presentation without creating attribution
// or correlator state. Stateful ingress metadata takes precedence when available.
func RADIUSDisplay(info PacketInfo) *types.RADIUSMetadata {
	if info.RADIUS != nil {
		return types.RADIUSMetadataFromObservation(info.RADIUS)
	}
	if info.Packet == nil {
		return nil
	}
	if !radius.MayContainRADIUS(info.Packet) {
		return nil
	}
	o, _, err := radius.DecodePacket(info.Packet.Data(), info.LinkType, info.Packet.Metadata().CaptureInfo, radius.CaptureScope{}, radius.Identity{})
	if err != nil {
		return nil
	}
	return types.RADIUSMetadataFromObservation(o)
}

// RADIUSAssociationNamespace validates the native source and independently
// checked visible/stripped path. Incomplete supplied facts stay direct-only.
// Wholly unstamped legacy callers retain their existing unscoped association.
func RADIUSAssociationNamespace(info PacketInfo) radius.AssociationNamespace {
	scope := info.ObservationScope
	stamp := PacketObservationScope(info.Packet)
	invalid := func() radius.AssociationNamespace {
		return radius.NewAssociationNamespace(observationscope.Scope{}, observationscope.Scope{})
	}
	if scope.Available() && stamp.Available() && scope != stamp {
		return invalid()
	}
	if !scope.Available() {
		scope = stamp
	}
	if !scope.Available() && !info.NativeEncapsulationScope.Available() && !HasPacketEncapsulationStamp(info.Packet) && info.OriginalRecord() == nil && info.SourcePath == "" && info.Provenance == nil {
		return radius.AssociationNamespace{}
	}
	if info.Packet == nil {
		return invalid()
	}
	if scope.InputFile() != "" && info.SourcePath != "" && scope.InputFile() != info.SourcePath {
		return invalid()
	}
	// For files Interface is a display label; the immutable file IDs carry
	// physical provenance. Live interface labels must agree when supplied.
	if scope.InputFile() == "" && scope.InterfaceName() != "" && info.Interface != "" && scope.InterfaceName() != info.Interface {
		return invalid()
	}
	// A supplied file path cannot disappear merely because the typed producer
	// left that fact unknown. Preserve it without replacing known facts.
	facts := scope.Facts()
	if info.SourcePath != "" {
		if facts.FileArgumentIndexKnown && facts.FileArgumentIndex != info.SourceIndex {
			return invalid()
		}
		if !facts.FileArgumentIndexKnown {
			facts.FileArgumentIndex, facts.FileArgumentIndexKnown = info.SourceIndex, true
		}
	}
	// SourceInterfaceID zero is also the classic-PCAP unavailable sentinel.
	// Only explicit typed/PCAPNG facts establish known zero; a nonzero scalar
	// is independently supplied file-interface evidence.
	if info.SourcePath != "" || facts.InputFile != "" || info.Provenance != nil {
		iface, known := info.SourceInterfaceID, info.SourceInterfaceID != 0
		if info.Provenance != nil && info.Provenance.Context.Format == offline.CaptureFormatPCAPNG {
			if known && iface != info.Provenance.Context.InterfaceID {
				return invalid()
			}
			iface, known = info.Provenance.Context.InterfaceID, true
		}
		if known {
			if facts.FileInterfaceIDKnown && facts.FileInterfaceID != iface {
				return invalid()
			}
			if !facts.FileInterfaceIDKnown {
				facts.FileInterfaceID, facts.FileInterfaceIDKnown = iface, true
			}
		}
	}
	if facts.InputFile == "" {
		facts.InputFile = info.SourcePath
	}
	if facts.InputFile == "" && facts.InterfaceName == "" {
		facts.InterfaceName = info.Interface
	}
	var err error
	scope, err = observationscope.New(facts)
	if err != nil {
		return invalid()
	}
	original := info.OriginalRecord()
	var prefix observationscope.Scope
	if original != nil {
		// Exact physical provenance proves the removed path even when a
		// packet-only adapter did not preserve a redundant derived stamp.
		view, err := packetview.Apply(original.Data(), original.LinkType(), original.Recipe())
		if err != nil || view.LinkType != info.LinkType || !bytes.Equal(view.Packet.Data(), info.Packet.Data()) {
			return invalid()
		}
		var known bool
		prefix, known = OriginalPacketEncapsulation(original)
		if !known {
			return invalid()
		}
		if HasPacketEncapsulationStamp(info.Packet) {
			bounded := packetview.DecodeOuter(info.Packet.Data(), info.LinkType)
			if bounded.Status != packetview.Terminal {
				return invalid()
			}
			if metadata := info.Packet.Metadata(); metadata != nil {
				*bounded.Packet.Metadata() = *metadata
			}
			actual, known := PacketEncapsulationScope(bounded.Packet)
			if !known || actual != prefix {
				return invalid()
			}
		}
	} else {
		if info.Provenance != nil && info.Provenance.Derived && !HasPacketEncapsulationStamp(info.Packet) {
			return invalid()
		}
		bounded := packetview.DecodeOuter(info.Packet.Data(), info.LinkType)
		if bounded.Status != packetview.Terminal {
			return invalid()
		}
		if metadata := info.Packet.Metadata(); metadata != nil {
			*bounded.Packet.Metadata() = *metadata
		}
		var known bool
		prefix, known = PacketEncapsulationScope(bounded.Packet)
		if !known {
			return invalid()
		}
	}
	if info.NativeEncapsulationScope.Available() && info.NativeEncapsulationScope != prefix {
		return invalid()
	}
	return radius.NewAssociationNamespace(scope, prefix)
}
