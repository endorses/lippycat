//go:build processor || tap || all

package processor

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

type preparedPacketEvent struct {
	file         bool
	info         capture.PacketInfo
	tcpOriginals preparedTCPOriginalEvent
}

type preparedTCPOriginalEvent struct {
	whole      []capture.PacketInfo
	fragmented capture.VerifiedTCPConnection
}

// validatePreparedPacketFacts validates the entire physical projection before any
// accepted-prefix event or duplicate ownership can change. Payload products are
// borrowed only for this synchronous processing attempt.
func validatePreparedPacketFacts(batch *source.PacketBatch, packets []*data.CapturedPacket) ([]preparedPacketEvent, error) {
	if batch == nil || batch.OfflineProvenanceVersion != packetwire.OfflineProvenanceVersion || len(batch.Envelopes) != len(packets) {
		return nil, fmt.Errorf("prepared protocol events require an explicit matching file profile")
	}
	if err := packetwire.ValidateOfflineProvenanceBatch(&data.PacketBatch{Packets: packets}, batch.OfflineProvenanceVersion); err != nil {
		return nil, err
	}
	prepared := make([]preparedPacketEvent, len(packets))
	for i, packet := range packets {
		if packet == nil {
			return nil, fmt.Errorf("prepared protocol event %d is nil", i)
		}
		if packet.OfflineProvenance == nil {
			if batch.Envelopes[i] == nil || batch.Envelopes[i].Source.PacketProvenance != nil {
				return nil, fmt.Errorf("prepared legacy event %d has contradictory file facts", i)
			}
			continue
		}
		decoded, value, err := packetwire.AnalysisPacketWithOfflineProvenance(packet)
		if err != nil {
			return nil, fmt.Errorf("prepared file event %d: %w", i, err)
		}
		envelope := batch.Envelopes[i]
		if envelope == nil {
			return nil, fmt.Errorf("prepared file event %d has no envelope", i)
		}
		origin, scope := envelope.Source, envelope.Source.ObservationScope
		argument, argumentKnown := scope.FileArgumentIndex()
		section, sectionKnown := scope.FileSectionID()
		iface, ifaceKnown := scope.FileInterfaceID()
		domain, domainKnown := scope.ObservationDomain()
		ng := value.Packet.Context.Format == offline.CaptureFormatPCAPNG
		if origin.Kind != pipeline.SourceGRPC || origin.OfflineRepresentation != uint32(value.Representation) || origin.PacketProvenance == nil || !radiusFileProvenanceEqual(origin.PacketProvenance, value.Packet) ||
			origin.NodeID != batch.SourceID || origin.ProducerSessionID != batch.ProducerSessionID || origin.CaptureEpoch != batch.CaptureEpoch ||
			origin.InterfaceName != packet.InterfaceName || scope.InterfaceName() != packet.InterfaceName || origin.InterfaceIndex != packet.InterfaceIndex ||
			origin.ObservationDomain != packet.ObservationDomain || origin.ObservationDomainKnown != packet.ObservationDomainKnown || domain != packet.ObservationDomain || domainKnown != packet.ObservationDomainKnown ||
			origin.InputFile != value.Packet.SourcePath || origin.ArgumentIndex != value.Packet.SourceIndex || origin.LogicalSequence != value.Packet.LogicalSequence ||
			!origin.ObservationTime.Equal(value.ObservationTime) || origin.ObservationTimeKnown != value.ObservationTimeKnown ||
			!envelope.CaptureTime.Equal(value.Packet.EffectiveCapture.Timestamp) || envelope.CaptureLength != value.Packet.EffectiveCapture.CaptureLength || envelope.OriginalLength != value.Packet.EffectiveCapture.Length || envelope.LinkType != value.Packet.EffectiveLinkType || !bytes.Equal(envelope.Data, decoded.Data()) ||
			!scope.Available() || scope.NodeID() != origin.NodeID || scope.ProducerSessionID() != origin.ProducerSessionID || scope.CaptureEpoch() != value.CaptureEpoch || scope.InputFile() != value.Packet.SourcePath ||
			!argumentKnown || argument != value.Packet.SourceIndex || sectionKnown != ng || ifaceKnown != ng || ng && (section != value.Packet.Context.SectionID || iface != value.Packet.Context.InterfaceID) {
			return nil, fmt.Errorf("prepared file event %d differs from decoded capture facts", i)
		}
		if packet.PacketViewRecipe != nil {
			if envelope.Original == nil || !bytes.Equal(envelope.Original.Data(), packet.Data) || uint32(envelope.Original.LinkType()) != packet.LinkType {
				return nil, fmt.Errorf("prepared file event %d differs from original byte owner", i)
			}
			ci, expected := envelope.Original.CaptureInfo(), value.Packet.OriginalCapture
			recipe := envelope.Original.Recipe()
			if !ci.Timestamp.Equal(expected.Timestamp) || ci.CaptureLength != expected.CaptureLength || ci.Length != expected.Length || ci.InterfaceIndex != expected.InterfaceIndex || value.Packet.ViewRecipe == nil || recipe.Version != value.Packet.ViewRecipe.Version || !slices.Equal(recipe.Steps, value.Packet.ViewRecipe.Steps) {
				return nil, fmt.Errorf("prepared file event %d differs from original capture owner", i)
			}
		} else if envelope.Original != nil {
			return nil, fmt.Errorf("prepared file event %d has an unrepresented original owner", i)
		}
		info := capture.PacketInfo{Packet: decoded, LinkType: value.Packet.EffectiveLinkType, Interface: packet.InterfaceName,
			SourcePath: origin.InputFile, SourceIndex: origin.ArgumentIndex, SourceSequence: origin.LogicalSequence, SourceInterfaceID: value.Packet.Context.InterfaceID,
			Original: envelope.Original, FragmentOriginals: envelope.FragmentOriginals, PreparedUDPFragments: envelope.ReceivedUDPFragments, Provenance: origin.PacketProvenance, ObservationScope: scope, ObservationTime: origin.ObservationTime, ObservationTimeKnown: origin.ObservationTimeKnown, RADIUS: envelope.RADIUS}
		prepared[i] = preparedPacketEvent{file: true, info: info}
	}
	return prepared, nil
}

func preparePacketEvents(batch *source.PacketBatch, packets []*data.CapturedPacket) ([]preparedPacketEvent, error) {
	prepared, err := validatePreparedPacketFacts(batch, packets)
	if err != nil {
		return nil, err
	}
	var ownerNode, ownerSession, ownerEpoch string
	for i, input := range prepared {
		if input.file && !input.info.ObservationTimeKnown {
			return nil, fmt.Errorf("prepared file event %d requires a known observation high-water", i)
		}
		if input.file {
			scope := input.info.ObservationScope
			if scope.NodeID() == "" || scope.ProducerSessionID() == "" || scope.CaptureEpoch() == "" {
				return nil, fmt.Errorf("prepared file event %d requires known ingress and physical capture ownership", i)
			}
			if ownerEpoch != "" && (ownerNode != scope.NodeID() || ownerSession != scope.ProducerSessionID() || ownerEpoch != scope.CaptureEpoch()) {
				return nil, fmt.Errorf("prepared file events have unrelated replay owners")
			}
			ownerNode, ownerSession, ownerEpoch = scope.NodeID(), scope.ProducerSessionID(), scope.CaptureEpoch()
			records, err := preparedTCPOriginalEventInputs(batch.Envelopes[i], input.info)
			if err != nil {
				return nil, fmt.Errorf("prepared file event %d: %w", i, err)
			}
			prepared[i].tcpOriginals = records
		}
	}
	return prepared, nil
}

// preparePreparedProtocolEvents validates all event inputs and claims the fixed
// runtime timeline before irreversible packet output. It does not observe events.
func (p *Processor) preparePreparedProtocolEvents(batch *source.PacketBatch, packets []*data.CapturedPacket) error {
	p.eventAnalysisMu.RLock()
	defer p.eventAnalysisMu.RUnlock()
	if p.eventRuntime == nil || !p.wantsEventAnalysisLocked() {
		return nil
	}
	prepared, err := preparePacketEvents(batch, packets)
	if err != nil {
		return err
	}
	return p.prepareEventTimelineForOwnerLocked(prepared, batch.CallAnalysisOwner)
}

// checkPreparedProtocolEvents checks constructor compatibility without claiming
// a timeline. Processing must still prepare the runtime before packet output.
func (p *Processor) checkPreparedProtocolEvents(batch *source.PacketBatch, packets []*data.CapturedPacket, owners ...string) error {
	p.eventAnalysisMu.RLock()
	defer p.eventAnalysisMu.RUnlock()
	if p.eventRuntime == nil || !p.wantsEventAnalysisLocked() {
		return nil
	}
	prepared, err := preparePacketEvents(batch, packets)
	if err != nil {
		return err
	}
	var infos []capture.PacketInfo
	for _, input := range prepared {
		if input.file {
			infos = append(infos, input.info)
		}
	}
	if len(owners) > 0 && owners[0] != "" {
		return p.eventRuntime.CheckPreparedPacketsForOwner(owners[0], infos)
	}
	return p.eventRuntime.CheckPreparedPackets(infos)
}

func (p *Processor) prepareEventTimelineLocked(prepared []preparedPacketEvent) error {
	return p.prepareEventTimelineForOwnerLocked(prepared, "")
}
func (p *Processor) prepareEventTimelineForOwnerLocked(prepared []preparedPacketEvent, owner string) error {
	var infos []capture.PacketInfo
	for _, input := range prepared {
		if input.file {
			infos = append(infos, input.info)
		}
	}
	if isRemotePreparedOwner(owner) {
		return p.eventRuntime.PreparePacketsForOwner(owner, infos)
	}
	return p.eventRuntime.PreparePackets(infos)
}

func (p *Processor) emitPreparedProtocolEvents(batch *source.PacketBatch, packets []*data.CapturedPacket) error {
	p.eventAnalysisMu.RLock()
	defer p.eventAnalysisMu.RUnlock()
	if p.eventRuntime == nil || !p.wantsEventAnalysisLocked() {
		return nil
	}
	prepared, err := preparePacketEvents(batch, packets)
	if err != nil {
		return err
	}
	if err := p.prepareEventTimelineForOwnerLocked(prepared, batch.CallAnalysisOwner); err != nil {
		return err
	}
	producer, provenance := p.eventSource(batch.SourceID)
	base := eventanalysis.Source{NodeID: producer, CaptureSource: provenance.CaptureSource, ProducerSessionID: batch.ProducerSessionID, CaptureEpoch: batch.CaptureEpoch, ProcessorNodeIDs: provenance.ProcessorNodeIDs}
	var firstErr error
	for i, packet := range packets {
		claim, include := p.beginPacketConsumer(batch, i, "analysis/events")
		if !include {
			continue
		}
		accepted := false
		if prepared[i].file {
			input := prepared[i].info
			current := base
			current.CaptureEpoch = input.ObservationScope.CaptureEpoch()
			current.InputFile, current.ObservationScope = input.SourcePath, input.ObservationScope
			current.InterfaceName, current.InterfaceIndex = input.Interface, input.SourceInterfaceID
			err = p.observePreparedFileEvent(batch.CallAnalysisOwner, current, prepared[i])
			accepted = err == nil
		} else {
			var results []bool
			results, err = p.eventRuntime.ObserveCapturedAccepted(base, []*data.CapturedPacket{packet})
			accepted = len(results) == 1 && results[0]
		}
		finishPacketConsumer(claim, accepted)
		if err != nil && firstErr == nil {
			firstErr = fmt.Errorf("prepared protocol event %d: %w", i, err)
		}
	}
	return firstErr
}

func (p *Processor) observePreparedFileEvent(owner string, source eventanalysis.Source, input preparedPacketEvent) error {
	remoteOwner := isRemotePreparedOwner(owner)
	if input.tcpOriginals.fragmented.Len() != 0 {
		if !remoteOwner {
			owner = ""
		}
		return p.eventRuntime.ObservePreparedSelectedTCPConnection(owner, source, input.info, input.tcpOriginals.fragmented)
	}
	observe := p.eventRuntime.ObservePreparedPacket
	if remoteOwner {
		observe = func(source eventanalysis.Source, info capture.PacketInfo) error {
			return p.eventRuntime.ObservePreparedPacketForOwner(owner, source, info)
		}
	}
	if len(input.tcpOriginals.whole) == 0 {
		return observe(source, input.info)
	}
	source.CaptureScope, source.Partial = events.CaptureScopeFiltered, true
	for _, original := range input.tcpOriginals.whole {
		if err := observe(source, original); err != nil {
			return err
		}
	}
	return nil
}
