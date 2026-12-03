//go:build hunter || all

package hunter

import (
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
)

// A group must be the one stamped by the native reader on the reassembled
// datagram. The group is physical evidence, while selection stays on the
// completed datagram and its independent, current matcher decision.
func (h *Hunter) voipEventUDPFragmentOwner(info capture.PacketInfo, group *packetview.FragmentOriginals) bool {
	stamped := capture.PacketInfo{Packet: info.Packet}
	scope := info.ObservationScope
	physicalSource := capture.PacketObservationScope(info.Packet)
	if !h.config.usesVoIPEventUDPFragments() || group.Len() == 0 || group != stamped.FragmentOriginalRecords() ||
		!scope.Available() || physicalSource != scope || info.OriginalRecord() != nil {
		return false
	}
	if h.IsOfflineCapture() {
		file := info.Provenance
		arg, known := scope.FileArgumentIndex()
		if file == nil || !file.Derived || !known || arg != file.SourceIndex || arg != info.SourceIndex ||
			file.SourcePath == "" || file.SourcePath != scope.InputFile() || file.SourcePath != info.SourcePath ||
			file.LogicalSequence != info.SourceSequence || !info.ObservationTimeKnown || group.PhysicalPolicyGeneration() != 0 {
			return false
		}
		if file.Context.Format == offline.CaptureFormatPCAPNG {
			section, haveSection := scope.FileSectionID()
			iface, haveInterface := scope.FileInterfaceID()
			return haveSection && haveInterface && section == file.Context.SectionID && iface == file.Context.InterfaceID &&
				iface == info.SourceInterfaceID
		}
		return true
	}

	if info.Provenance != nil || info.SourcePath != "" || scope.InputFile() != "" ||
		scope.InterfaceName() == "" || scope.InterfaceName() != info.Interface ||
		!h.captureManager.LiveFragmentPolicyCurrent(group.PhysicalPolicyGeneration()) {
		return false
	}
	handle, known := group.LiveCaptureHandle()
	sourceHandle, sourceKnown := scope.LiveHandleIndex()
	return known && (!sourceKnown || handle == sourceHandle)
}

func verifyVoIPEventUDPFragments(info capture.PacketInfo, group *packetview.FragmentOriginals) (observationscope.Scope, *capture.VerifiedUDPFragments, error) {
	var (
		scope   observationscope.Scope
		checked *capture.VerifiedUDPFragments
		err     error
	)
	if info.Provenance != nil {
		for i := 0; i < group.Len(); i++ {
			_, _, ci, _, known := group.Record(i)
			if known && ci.Timestamp.After(info.ObservationTime) {
				return scope, nil, fmt.Errorf("UDP fragment exceeds replay observation progress")
			}
		}
		scope, checked, err = capture.DeriveNativeFiniteUDPFragments(group, info.Packet.Data(), info.Provenance)
	} else {
		_, _, ci, _, known := group.Record(group.Len() - 1)
		completion := info.Packet.Metadata().CaptureInfo
		if !ci.Timestamp.Equal(completion.Timestamp) || known == completion.Timestamp.IsZero() {
			return scope, nil, fmt.Errorf("UDP fragment completion differs from the native observation")
		}
		iface := capture.CaptureInterfaceIndex(info.Packet)
		for i := 0; i < group.Len(); i++ {
			_, _, member, _, _ := group.Record(i)
			if uint64(member.InterfaceIndex) != uint64(iface) {
				return scope, nil, fmt.Errorf("UDP fragment differs from the native interface")
			}
		}
		scope, checked, err = capture.DeriveLiveUDPFragmentObservation(group, info.Packet.Data(), info.LinkType)
	}
	if err != nil {
		return scope, nil, err
	}
	if checked == nil {
		return scope, nil, fmt.Errorf("the verified UDP fragment group has no terminal UDP view")
	}
	count, _, _ := checked.Counts()
	if count != uint64(group.Len()) {
		return scope, nil, fmt.Errorf("the verified UDP fragment group has an unproven payload extent")
	}
	layers, known := scope.Encapsulation()
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: known, Layers: layers})
	if err != nil {
		return scope, nil, err
	}
	if info.NativeEncapsulationScope.Available() && info.NativeEncapsulationScope != prefix {
		return scope, nil, fmt.Errorf("UDP fragment group differs from the selected encapsulation")
	}
	return prefix, checked, nil
}
