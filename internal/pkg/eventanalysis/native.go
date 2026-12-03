package eventanalysis

import (
	"bytes"
	"fmt"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// nativeObservation separates a supplied effective capture time (which may be
// synthetic) from evidence of a physically timed original. Neither is encoded
// through signed Unix nanoseconds before native analysis.
type nativeObservation struct {
	at                      time.Time
	progress                time.Time
	progressKnown           bool
	supplied, physicalKnown bool
	physicalTruncated       bool
	radius                  *radius.Observation
}

func nativeObservationForInfo(info capture.PacketInfo, at time.Time) nativeObservation {
	offline := info.SourcePath != "" || info.Provenance != nil || info.ObservationScope.InputFile() != "" || info.ObservationTimeKnown
	supplied := offline || !at.IsZero()
	physical := supplied
	if info.Provenance != nil && info.Provenance.Context.TimestampMissing {
		physical = false
	}
	var physicalTruncated bool
	if original := info.OriginalRecord(); original != nil {
		captureInfo := original.CaptureInfo()
		physicalTruncated = captureInfo.CaptureLength < captureInfo.Length
	}
	return nativeObservation{at: at, progress: info.ObservationTime, progressKnown: info.ObservationTimeKnown, supplied: supplied, physicalKnown: physical, physicalTruncated: physicalTruncated, radius: info.RADIUS}
}

// ObserveEnvelopes observes verified native capture values without a packet-wire
// timestamp conversion. Legacy remote packets must use ObserveCaptured instead.
func (r *Runtime) ObserveEnvelopes(source Source, envelopes []*pipeline.PacketEnvelope) error {
	_, err := r.observeEnvelopes(source, envelopes, false)
	return err
}

// ObserveEnvelopesAccepted reports per-original analysis admission. Envelopes and
// their immutable payload remain borrowed for the duration of this call.
func (r *Runtime) ObserveEnvelopesAccepted(source Source, envelopes []*pipeline.PacketEnvelope) ([]bool, error) {
	return r.observeEnvelopes(source, envelopes, true)
}
func (r *Runtime) observeEnvelopes(source Source, envelopes []*pipeline.PacketEnvelope, collect bool) ([]bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer r.notifyCounterObserversLocked()
	if r.closed {
		return nil, fmt.Errorf("event analysis runtime is closed")
	}
	var accepted []bool
	if collect {
		accepted = make([]bool, len(envelopes))
	}
	var firstErr error
	invalid := 0
	for i, envelope := range envelopes {
		if envelope != nil && envelope.Source.Kind == pipeline.SourceLiveCapture && envelope.NativeLiveTCPOriginalsRetired {
			// The physical group lost its source authority. Its logical packet
			// remains available to other consumers, with no event claim here.
			continue
		}
		err := r.observeEnvelope(source, envelope)
		if err != nil {
			r.addOwnedCounter(&r.stats.Invalid, 1)
			invalid++
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if collect {
			accepted[i] = true
		}
	}
	if invalid > 0 {
		return accepted, fmt.Errorf("analyze native envelopes: %d of %d invalid: %w", invalid, len(envelopes), firstErr)
	}
	return accepted, nil
}
func (r *Runtime) observeEnvelope(source Source, e *pipeline.PacketEnvelope) error {
	if e == nil {
		return fmt.Errorf("native envelope is required")
	}
	if e.Source.Kind != pipeline.SourceLiveCapture && e.Source.Kind != pipeline.SourcePCAPReplay {
		return fmt.Errorf("native event analysis requires local capture provenance")
	}
	domain := clockdomain.Live
	if e.Source.Kind == pipeline.SourcePCAPReplay {
		domain = clockdomain.Replay
	}
	if domain == clockdomain.Replay {
		if err := r.admitNativeReplay(); err != nil {
			return err
		}
	}
	restore := r.selectDomain(domain)
	defer restore()
	if e.Source.Kind == pipeline.SourcePCAPReplay && len(e.TCPOriginalOrdinals) != 0 {
		return r.observeNativeFileTCPOriginals(source, e)
	}
	if e.Source.Kind == pipeline.SourceLiveCapture && e.NativeLiveTCPProvenance != (packetview.LiveTCPProvenance{}) {
		return r.observeNativeLiveTCPOriginals(source, e)
	}
	raw, err := grpcadapter.NativeCapturedPacketCarrier(e, !r.transportOnlyProfile())
	if err != nil {
		return err
	}
	var packet gopacket.Packet
	if r.transportOnlyProfile() {
		// Dedicated profiles own application admission. Re-decode only transport,
		// rather than forcing a caller's lazy application decoder before reservation.
		packet = gopacket.NewPacket(e.Data, transportOnlyDecoder{e.LinkType}, gopacket.NoCopy)
		packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: e.CaptureTime, CaptureLength: e.CaptureLength, Length: e.OriginalLength, InterfaceIndex: int(e.Source.InterfaceIndex), AncillaryData: e.NativePacketAncillaryData()}
	} else {
		packet = e.Packet()
	}
	if packet == nil {
		return fmt.Errorf("native capture packet is required")
	}
	if source.NodeID == "" {
		source.NodeID = e.Source.NodeID
	}
	if source.ProducerSessionID == "" {
		source.ProducerSessionID = e.Source.ProducerSessionID
	}
	if source.CaptureSource == "" {
		source.CaptureSource = e.Source.NodeID
	}
	if source.CaptureEpoch == "" {
		source.CaptureEpoch = e.Source.CaptureEpoch
	}
	if source.InterfaceName == "" {
		source.InterfaceName = e.Source.InterfaceName
	}
	if source.InputFile == "" {
		source.InputFile = e.Source.InputFile
	}
	if !source.ObservationScope.Available() {
		source.ObservationScope = e.Source.ObservationScope
	}
	if source.InterfaceIndex == 0 {
		source.InterfaceIndex = e.Source.InterfaceIndex
	}
	var fragments *capture.VerifiedUDPFragments
	if e.Source.Kind == pipeline.SourceLiveCapture && e.NativeLiveUDPOriginals != nil {
		fragments, err = nativeLiveUDPFragments(&source, e)
		if err != nil {
			logger.Debug("Skipping unverified local UDP connection counts", "error", err)
		}
	}
	if e.Source.Kind == pipeline.SourcePCAPReplay && e.FragmentOriginals != nil {
		if _, udp := packet.TransportLayer().(*layers.UDP); udp {
			var checked observationscope.Scope
			checked, fragments, err = nativeFileUDPFragments(e)
			if err != nil {
				return err
			}
			if fragments != nil {
				if source.ObservationScope != e.Source.ObservationScope || source.InputFile != e.Source.InputFile ||
					source.CheckedEncapsulationScope.Available() && source.CheckedEncapsulationScope != checked ||
					e.Source.NativeEncapsulationScope.Available() && e.Source.NativeEncapsulationScope != checked {
					return fmt.Errorf("native UDP fragments differ from the selected capture scope or encapsulation")
				}
				source.CheckedEncapsulationScope = checked
			}
		}
	}
	if fragments == nil {
		source, err = sourceWithCheckedEncapsulation(source, e.Source.NativeEncapsulationScope, packet, e.LinkType, e.Original, e.Source.PacketProvenance != nil && e.Source.PacketProvenance.Derived)
		if err != nil {
			return err
		}
	}
	hint := ""
	if raw.Metadata == nil {
		if r.transportOnlyProfile() {
			raw.Metadata = capturedTransportMetadata(packet)
			hint = r.profileProtocolHint()
		} else {
			raw.Metadata, hint = protocolmeta.EnrichForReassembly(packet)
		}
	}
	info := capture.PacketInfo{Packet: packet, Original: e.Original, SourcePath: e.Source.InputFile, Provenance: e.Source.PacketProvenance, ObservationScope: e.Source.ObservationScope, ObservationTime: e.Source.ObservationTime, ObservationTimeKnown: e.Source.ObservationTimeKnown, RADIUS: e.RADIUS}
	native := nativeObservationForInfo(info, e.CaptureTime)
	if e.Original != nil {
		view, viewErr := packetview.Apply(e.Original.Data(), e.Original.LinkType(), e.Original.Recipe())
		if viewErr != nil {
			return viewErr
		}
		if view.Status != packetview.Terminal {
			native.radius = nil
		}
	}
	if e.Source.Kind == pipeline.SourcePCAPReplay {
		native.supplied = true
		native.physicalKnown = e.Source.PacketProvenance == nil || !e.Source.PacketProvenance.Context.TimestampMissing
	}
	observedAt, err := r.observeDecodedCaptured(source, raw, hint, packet, &native, fragments)
	if err != nil {
		return err
	}
	r.expireAfterBatch(observedAt)
	return nil
}

// The local tap can publish a logical packet even when optional physical
// evidence fails validation. Install a checked path only after the group
// matches the complete packet, source, handle, interface and completion time.
func nativeLiveUDPFragments(source *Source, e *pipeline.PacketEnvelope) (*capture.VerifiedUDPFragments, error) {
	group := e.NativeLiveUDPOriginals
	info := captureadapter.ToPacketInfo(e)
	ci := info.Packet.Metadata().CaptureInfo
	if source.CaptureSource != e.Source.NodeID || source.CaptureSource == "" ||
		!bytes.Equal(info.Packet.Data(), e.Data) || ci.CaptureLength != e.CaptureLength || ci.Length != e.OriginalLength || !ci.Timestamp.Equal(e.CaptureTime) {
		return nil, fmt.Errorf("native UDP fragments differ from the selected capture")
	}
	captureIndex := capture.CaptureInterfaceIndex(info.Packet)
	for i := 0; i < group.Len(); i++ {
		_, _, member, _, known := group.Record(i)
		if uint64(member.InterfaceIndex) != uint64(captureIndex) {
			return nil, fmt.Errorf("native UDP fragment differs from the selected interface")
		}
		if i == group.Len()-1 && (!member.Timestamp.Equal(ci.Timestamp) || known == ci.Timestamp.IsZero()) {
			return nil, fmt.Errorf("native UDP fragment differs from the completion timestamp")
		}
	}
	path, fragments, err := capture.DeriveLiveUDPFragmentObservation(group, e.Data, e.LinkType)
	if err != nil || fragments == nil {
		return nil, err
	}
	if count, _, _ := fragments.Counts(); count == 0 {
		return nil, nil
	}
	layers, known := path.Encapsulation()
	checked, err := observationscope.New(observationscope.Facts{EncapsulationKnown: known, Layers: layers})
	if err != nil {
		return nil, err
	}
	if source.CheckedEncapsulationScope.Available() && source.CheckedEncapsulationScope != checked {
		return nil, fmt.Errorf("native UDP fragments differ from the selected encapsulation")
	}
	// The processor publishes local events under its own producer ID. The
	// physical observation scope belongs to the tap's local capture source.
	captureSource := *source
	captureSource.NodeID = source.CaptureSource
	captureSource.CheckedEncapsulationScope = checked
	info.FragmentOriginals = group
	if err := validateNativeUDPProjection(captureSource, info, fragments); err != nil {
		return nil, err
	}
	source.CheckedEncapsulationScope = checked
	return fragments, nil
}

// validateNativeUDPProjection ties the already verified physical group to its
// local capture observation before the runtime admits a clock or protocol state.
func validateNativeUDPProjection(source Source, info capture.PacketInfo, fragments *capture.VerifiedUDPFragments) error {
	group, scope := info.FragmentOriginalRecords(), info.ObservationScope
	if info.Packet == nil || info.Packet.Metadata() == nil || fragments == nil || group == nil || fragments.Originals() != group ||
		info.OriginalRecord() != nil || len(info.TCPOriginals) != 0 || info.PreparedUDPFragments != nil {
		return fmt.Errorf("local UDP observation requires its verified physical fragment group")
	}
	if count, _, _ := fragments.Counts(); count == 0 || count != uint64(group.Len()) {
		return fmt.Errorf("local UDP observation requires exact physical contributor counts")
	}
	if scope.NodeID() == "" || scope.CaptureEpoch() == "" || source.NodeID != "" && source.NodeID != scope.NodeID() ||
		source.CaptureEpoch != "" && source.CaptureEpoch != scope.CaptureEpoch() ||
		source.ObservationScope.Available() && source.ObservationScope != scope || source.InputFile != "" && source.InputFile != info.SourcePath ||
		scope.InputFile() != info.SourcePath || source.InterfaceName != "" && source.InterfaceName != info.Interface {
		return fmt.Errorf("local UDP fragment source differs from the selected observation")
	}
	if !source.CheckedEncapsulationScope.Available() ||
		info.NativeEncapsulationScope.Available() && source.CheckedEncapsulationScope != info.NativeEncapsulationScope {
		return fmt.Errorf("local UDP fragments require a consistent verified encapsulation")
	}
	if err := validateCheckedEncapsulation(source.CheckedEncapsulationScope); err != nil {
		return err
	}
	if info.SourcePath == "" {
		handle, known := group.LiveCaptureHandle()
		scopeHandle, scoped := scope.LiveHandleIndex()
		if info.Provenance != nil || fragments.FiniteOriginals() != nil || !known || scoped && scopeHandle != handle ||
			group.PhysicalPolicyGeneration() == 0 || scope.InterfaceName() == "" || scope.InterfaceName() != info.Interface || info.ObservationTimeKnown ||
			source.InterfaceIndex != 0 && source.InterfaceIndex != capture.CaptureInterfaceIndex(info.Packet) {
			return fmt.Errorf("local UDP fragments differ from their live capture source")
		}
		return nil
	}
	p, ci := info.Provenance, info.Packet.Metadata().CaptureInfo
	arg, known := scope.FileArgumentIndex()
	if p == nil || !p.Derived || fragments.FiniteOriginals() != group || group.PhysicalPolicyGeneration() != 0 ||
		p.SourcePath != info.SourcePath || !known || p.SourceIndex != arg || info.SourceIndex != arg || p.LogicalSequence != info.SourceSequence ||
		source.InterfaceIndex != 0 && source.InterfaceIndex != info.SourceInterfaceID || p.EffectiveLinkType != info.LinkType ||
		p.EffectiveCapture.CaptureLength != ci.CaptureLength || p.EffectiveCapture.Length != ci.Length || !p.EffectiveCapture.Timestamp.Equal(ci.Timestamp) ||
		!info.ObservationTimeKnown || ci.Timestamp.After(info.ObservationTime) {
		return fmt.Errorf("local UDP fragments differ from the selected file observation")
	}
	if p.Context.Format == offline.CaptureFormatPCAPNG {
		section, sectionKnown := scope.FileSectionID()
		iface, ifaceKnown := scope.FileInterfaceID()
		if !sectionKnown || section != p.Context.SectionID || !ifaceKnown || iface != p.Context.InterfaceID || iface != info.SourceInterfaceID {
			return fmt.Errorf("local UDP fragments differ from their file interface")
		}
	}
	for i := 0; i < group.Len(); i++ {
		_, _, ci, _, timed := group.Record(i)
		if timed && ci.Timestamp.After(info.ObservationTime) {
			return fmt.Errorf("local UDP fragment exceeds file observation progress")
		}
	}
	return nil
}

// Legacy transformations may retain a packet for PCAP without a supported
// mapping from its application bytes to individual fragments.
func nativeFileUDPFragments(e *pipeline.PacketEnvelope) (observationscope.Scope, *capture.VerifiedUDPFragments, error) {
	p, scope := e.Source.PacketProvenance, e.Source.ObservationScope
	if e.Original != nil || p == nil || p.ViewRecipe != nil {
		return observationscope.Scope{}, nil, nil
	}
	selected, _ := e.Source.NativeEncapsulationScope.Encapsulation()
	var vxlan bool
	for _, layer := range selected {
		switch layer.Kind() {
		case observationscope.LayerVLAN:
		case observationscope.LayerVXLAN:
			if vxlan {
				return observationscope.Scope{}, nil, nil
			}
			vxlan = true
		default:
			return observationscope.Scope{}, nil, nil
		}
	}
	arg, argKnown := scope.FileArgumentIndex()
	if !p.Derived || p.SourcePath == "" || p.SourcePath != e.Source.InputFile || p.SourcePath != scope.InputFile() ||
		!argKnown || arg != p.SourceIndex || e.Source.ArgumentIndex != arg || e.Source.LogicalSequence != p.LogicalSequence ||
		p.EffectiveLinkType != e.LinkType || e.CaptureLength != p.EffectiveCapture.CaptureLength || e.OriginalLength != p.EffectiveCapture.Length ||
		!e.CaptureTime.Equal(p.EffectiveCapture.Timestamp) || !e.Source.ObservationTimeKnown {
		return observationscope.Scope{}, nil, fmt.Errorf("native UDP fragments differ from the selected file observation")
	}
	if p.Context.Format == offline.CaptureFormatPCAPNG {
		section, sectionKnown := scope.FileSectionID()
		iface, ifaceKnown := scope.FileInterfaceID()
		if !sectionKnown || section != p.Context.SectionID || !ifaceKnown || iface != p.Context.InterfaceID || iface != e.Source.InterfaceIndex {
			return observationscope.Scope{}, nil, fmt.Errorf("native UDP fragments differ from their file interface")
		}
	}
	for i := 0; i < e.FragmentOriginals.Len(); i++ {
		_, _, ci, _, timed := e.FragmentOriginals.Record(i)
		if timed && ci.Timestamp.After(e.Source.ObservationTime) {
			return observationscope.Scope{}, nil, fmt.Errorf("native UDP fragment exceeds file observation progress")
		}
	}
	checked, udp, err := capture.DeriveNativeFiniteUDPFragments(e.FragmentOriginals, e.Data, p)
	if err != nil {
		return observationscope.Scope{}, nil, fmt.Errorf("verify native file UDP fragments: %w", err)
	}
	physical, known := checked.Encapsulation()
	prefix, err := observationscope.New(observationscope.Facts{EncapsulationKnown: known, Layers: physical})
	return prefix, udp, err
}
