//go:build processor || tap || all

package processor

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// normalizeRADIUS revalidates transported observations before presentation or
// events. Legacy raw traffic gets local observational association only; neither
// path confers LI authorization through generic filter IDs.
func (p *Processor) normalizeRADIUS(sourceID string, packets []*data.CapturedPacket) {
	if err := p.normalizeRADIUSBatch(&source.PacketBatch{SourceID: sourceID}, packets); err != nil {
		logger.Warn("Invalid RADIUS capture batch", "source_id", sourceID, "error", err)
	}
}

func (p *Processor) normalizeRADIUSLegacyLocked(batch *source.PacketBatch, packets []*data.CapturedPacket) {
	sourceID := batch.SourceID
	for _, packet := range packets {
		if packet == nil {
			continue
		}
		if p.radiusCapture != nil && packet.TimestampNs != 0 {
			p.radiusCapture.AdvanceDomain(clockdomain.Live, time.Unix(0, packet.TimestampNs))
		}
		claimed := packet.Radius != nil
		observation, err := grpcadapter.RADIUSFromProto(packet)
		if err != nil {
			logger.Warn("Invalid RADIUS provenance", "source_id", sourceID, "error", err)
			packet.Radius = nil
		}
		if observation == nil {
			if p.radiusCapture == nil {
				p.radiusCapture, err = radius.NewCaptureProcessor(radius.CaptureScope{OriginNodeID: "processor:" + p.config.ProcessorID, SourceID: "legacy"})
				if err != nil {
					logger.Error("Initialize RADIUS observations", "error", err)
					continue
				}
			}
			analysis, analysisErr := packetwire.AnalysisCapturedPacket(packet)
			if analysisErr != nil {
				continue
			}
			decoded, analysisErr := packetwire.AnalysisPacket(packet)
			if analysisErr != nil {
				continue
			}
			decoded.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(0, packet.TimestampNs), CaptureLength: int(analysis.CaptureLength), Length: int(analysis.OriginalLength)}
			captureSource := fmt.Sprintf("%d:%s:%d:%d:%s", len(sourceID), sourceID, packet.InterfaceIndex, len(packet.InterfaceName), packet.InterfaceName)
			var namespace radius.AssociationNamespace
			if radius.IsCaptureCandidate(decoded) {
				namespace = rawRADIUSAssociationNamespace(batch, packet)
			}
			if packet.TimestampNs == 0 {
				observation = p.radiusCapture.ProcessUnclockedDomain(clockdomain.Live, decoded, layers.LinkType(analysis.LinkType), captureSource, nil, namespace)
			} else {
				p.radiusCapture.AdvanceDomain(clockdomain.Live, time.Unix(0, packet.TimestampNs))
				observation = p.radiusCapture.Process(decoded, layers.LinkType(analysis.LinkType), captureSource, nil, namespace)
			}
		}
		if observation != nil || claimed {
			packet.MatchedFilterIds, packet.DirectMatchedFilterIds, packet.InheritedMatchedFilterIds = nil, nil, nil
		}
		if observation == nil {
			continue
		}
		packet.Radius = grpcadapter.RADIUSToProto(observation)
		if packet.Metadata == nil {
			packet.Metadata = &data.PacketMetadata{}
		}
		m := types.RADIUSMetadataFromObservation(observation)
		packet.Metadata.Protocol, packet.Metadata.Info = "RADIUS", m.Summary()
		packet.Metadata.SrcIp, packet.Metadata.DstIp = observation.Endpoints.Source.Addr().String(), observation.Endpoints.Destination.Addr().String()
		packet.Metadata.SrcPort, packet.Metadata.DstPort = uint32(observation.Endpoints.Source.Port()), uint32(observation.Endpoints.Destination.Port())
		packet.Metadata.Transport = "udp"
		// Conflicting peer-supplied protocol metadata cannot route RADIUS into VoIP.
		packet.Metadata.Sip, packet.Metadata.Rtp = nil, nil
		packet.Metadata.Dns, packet.Metadata.Email, packet.Metadata.Tls, packet.Metadata.Http = nil, nil, nil, nil
	}
}

func rawRADIUSAssociationNamespace(batch *source.PacketBatch, packet *data.CapturedPacket) radius.AssociationNamespace {
	// Legacy packets belong to the stream that supplied them. A verified capture
	// owner can also establish continuity across transport reconnects.
	facts := observationscope.Facts{NodeID: batch.SourceID, ProducerSessionID: batch.DetectionOwner, InterfaceName: packet.InterfaceName, InterfaceIndex: packet.InterfaceIndex, InterfaceIndexKnown: packet.InterfaceIndex != 0}
	if batch.RADIUSSourceTrusted && batch.ProducerSessionID != "" && batch.CaptureEpoch != "" {
		facts.ProducerSessionID, facts.CaptureEpoch = batch.ProducerSessionID, batch.CaptureEpoch
	}
	scope, err := observationscope.New(facts)
	var prefix observationscope.Scope
	if err == nil && packet.CaptureLength == packet.OriginalLength && uint64(packet.CaptureLength) == uint64(len(packet.Data)) {
		recipe := packetview.Recipe{Version: packetview.Version}
		if packet.PacketViewRecipe != nil {
			recipe, err = packetwire.RecipeFromProto(packet.PacketViewRecipe)
		}
		if err == nil {
			prefix, _ = capture.OriginalDataEncapsulation(packet.Data, layers.LinkType(packet.LinkType), recipe)
		}
	}
	return radius.NewAssociationNamespace(scope, prefix)
}

// radiusFileInput borrows one validated effective view for this synchronous
// batch. Association state remains inside the existing bounded correlator.
type radiusFileInput struct {
	namespace  radius.AssociationNamespace
	packet     gopacket.Packet
	provenance packetwire.OfflineProvenance
	sourceKey  string
	isolated   bool
	ownerKey   string
	owner      *radius.ReplayOwner
}

func (p *Processor) normalizeRADIUSBatch(batch *source.PacketBatch, packets []*data.CapturedPacket) error {
	if batch == nil {
		return errors.New("missing RADIUS batch owner")
	}
	if err := packetwire.ValidateOfflineProvenanceBatchHeaders(&data.PacketBatch{Packets: packets}, 1); err != nil {
		return err
	}
	files := make([]radiusFileInput, len(packets))
	owner := batch.DetectionOwner
	for i, packet := range packets {
		if packet == nil || packet.OfflineProvenance == nil {
			continue
		}
		decoded, value, err := packetwire.AnalysisPacketWithOfflineProvenance(packet)
		if err != nil {
			return fmt.Errorf("validate file RADIUS input %d: %w", i, err)
		}
		if i >= len(batch.Envelopes) || batch.Envelopes[i] == nil {
			return errors.New("file RADIUS input has no decoded owner")
		}
		envelope := batch.Envelopes[i]
		scope := envelope.Source.ObservationScope
		argument, argumentKnown := scope.FileArgumentIndex()
		section, sectionKnown := scope.FileSectionID()
		iface, ifaceKnown := scope.FileInterfaceID()
		ng := value.Packet.Context.Format == offline.CaptureFormatPCAPNG
		if scope.NodeID() != envelope.Source.NodeID || scope.ProducerSessionID() != envelope.Source.ProducerSessionID || scope.InterfaceName() != envelope.Source.InterfaceName || envelope.Source.InterfaceName != packet.InterfaceName || sectionKnown != ng || ifaceKnown != ng || ng && (section != value.Packet.Context.SectionID || iface != value.Packet.Context.InterfaceID) {
			return errors.New("file RADIUS scope differs from decoded provenance")
		}
		if envelope.Source.PacketProvenance == nil || !radiusFileProvenanceEqual(envelope.Source.PacketProvenance, value.Packet) || !bytes.Equal(envelope.Data, decoded.Data()) || envelope.CaptureLength != value.Packet.EffectiveCapture.CaptureLength || envelope.OriginalLength != value.Packet.EffectiveCapture.Length || envelope.LinkType != value.Packet.EffectiveLinkType || envelope.Source.NodeID != batch.SourceID || envelope.Source.ProducerSessionID != batch.ProducerSessionID || envelope.Source.CaptureEpoch != batch.CaptureEpoch || envelope.Source.InputFile != value.Packet.SourcePath || envelope.Source.ArgumentIndex != value.Packet.SourceIndex || envelope.Source.LogicalSequence != value.Packet.LogicalSequence || !scope.Available() || !argumentKnown || argument != value.Packet.SourceIndex || scope.InputFile() != value.Packet.SourcePath || scope.CaptureEpoch() != value.CaptureEpoch || !envelope.CaptureTime.Equal(value.Packet.EffectiveCapture.Timestamp) || envelope.Source.ObservationTimeKnown != value.ObservationTimeKnown || !envelope.Source.ObservationTime.Equal(value.ObservationTime) {
			return errors.New("file RADIUS input differs from decoded provenance")
		}
		// Untrusted or incomplete file origins cannot share a transport owner's
		// association state. Keep unavailable file epoch unavailable; never replace
		// it with the transport epoch. Encoding preserves the exact private key in
		// the existing UTF-8 scope field and existing charged correlation storage.
		isolated := !batch.MediaSourceTrusted || scope.NodeID() == "" || scope.ProducerSessionID() == "" || scope.CaptureEpoch() == ""
		// Original+recipe validation above establishes the exact effective view.
		// Reconstruct the physical checked path before any owner clock advances;
		// representative analysis bytes never assert an original complete path.
		prefix := observationscope.Scope{}
		if value.Representation == packetwire.OfflineOriginal {
			recipe := packetview.Recipe{Version: packetview.Version}
			if packet.PacketViewRecipe != nil {
				recipe, err = packetwire.RecipeFromProto(packet.PacketViewRecipe)
				if err != nil {
					return err
				}
			}
			if checked, known := capture.OriginalDataEncapsulation(packet.Data, layers.LinkType(packet.LinkType), recipe); known {
				prefix = checked
			}
		}
		if envelope.Source.NativeEncapsulationScope.Available() && envelope.Source.NativeEncapsulationScope != prefix {
			return errors.New("file RADIUS checked path differs from original")
		}
		namespace := radius.NewAssociationNamespace(scope, prefix)
		files[i] = radiusFileInput{namespace: namespace, packet: decoded, provenance: value, sourceKey: base64.RawURLEncoding.EncodeToString([]byte(scope.LocalKey())), isolated: isolated}
	}
	// Reserve a fallback owner only after every record validated successfully.
	for i := range files {
		if files[i].packet == nil {
			continue
		}
		isolation := ""
		if files[i].isolated {
			if owner == "" {
				owner = p.nextEnrichmentOwner()
			}
			isolation = strconv.Itoa(len(owner)) + ":" + owner
		}
		files[i].sourceKey = "file/" + isolation + "/" + files[i].sourceKey
		continuity := batch.DetectionOwner
		if continuity == "" {
			continuity = isolation
		}
		scope := batch.Envelopes[i].Source.ObservationScope
		files[i].ownerKey = radiusFileOwnerKey(continuity, scope.NodeID(), scope.ProducerSessionID(), scope.CaptureEpoch())
	}

	p.radiusMu.Lock()
	defer p.radiusMu.Unlock()
	// Reserve every pass owner before advancing a clock or mutating annotations.
	for i := range files {
		if files[i].packet == nil {
			continue
		}
		if p.radiusCapture == nil {
			var err error
			p.radiusCapture, err = radius.NewCaptureProcessor(radius.CaptureScope{OriginNodeID: "processor:" + p.config.ProcessorID, SourceID: "legacy"})
			if err != nil {
				return fmt.Errorf("initialize file RADIUS observations: %w", err)
			}
		}
		var err error
		files[i].owner, err = p.radiusCapture.AcquireReplayOwner(files[i].ownerKey)
		if err != nil {
			return fmt.Errorf("reserve file RADIUS owner: %w", err)
		}
	}
	for i, packet := range packets {
		if packet == nil {
			continue
		}
		input := files[i]
		if input.packet == nil {
			p.normalizeRADIUSLegacyLocked(batch, []*data.CapturedPacket{packet})
			continue
		}
		if input.provenance.ObservationTimeKnown {
			if err := p.radiusCapture.AdvanceReplayOwner(input.owner, input.provenance.ObservationTime); err != nil {
				return err
			}
		}
		claimed := packet.Radius != nil
		if claimed {
			logger.Warn("Imported file RADIUS claim is not capture authority", "source_id", batch.SourceID)
			packet.Radius = nil
		}
		var observation *radius.Observation
		var err error
		if input.provenance.Packet.Context.TimestampMissing {
			observation, err = p.radiusCapture.ProcessUnclockedReplayOwner(input.owner, input.packet, input.provenance.Packet.EffectiveLinkType, input.sourceKey, input.namespace)
		} else {
			observation, err = p.radiusCapture.ProcessReplayOwner(input.owner, input.packet, input.provenance.Packet.EffectiveLinkType, input.sourceKey, input.namespace)
		}
		if err != nil {
			return err
		}
		if observation != nil || claimed {
			packet.MatchedFilterIds, packet.DirectMatchedFilterIds, packet.InheritedMatchedFilterIds = nil, nil, nil
		}
		if observation == nil {
			continue
		}
		envelope := batch.Envelopes[i]
		envelope.RADIUS = observation
		envelope.RADIUSValidationError = nil
		// Original missing-time availability stays on provenance; association was
		// unclocked and cannot seed or inherit request evidence.
		if err := grpcadapter.RADIUSWireTimes(observation, input.provenance.Packet.Context.TimestampMissing); err != nil {
			envelope.RADIUSValidationError = err
			logger.Warn("File RADIUS observation has no supported signed wire timestamp", "source_id", batch.SourceID, "error", err)
		} else {
			packet.Radius = grpcadapter.RADIUSToProto(observation)
		}
		if packet.Metadata == nil {
			packet.Metadata = &data.PacketMetadata{}
		}
		m := types.RADIUSMetadataFromObservation(observation)
		packet.Metadata.Protocol, packet.Metadata.Info = "RADIUS", m.Summary()
		packet.Metadata.SrcIp, packet.Metadata.DstIp = observation.Endpoints.Source.Addr().String(), observation.Endpoints.Destination.Addr().String()
		packet.Metadata.SrcPort, packet.Metadata.DstPort = uint32(observation.Endpoints.Source.Port()), uint32(observation.Endpoints.Destination.Port())
		packet.Metadata.Transport = "udp"
		packet.Metadata.Sip, packet.Metadata.Rtp = nil, nil
		packet.Metadata.Dns, packet.Metadata.Email, packet.Metadata.Tls, packet.Metadata.Http = nil, nil, nil, nil
	}
	return nil
}

// radiusDeliveryStats belongs to one processor. All fields count RADIUS callback
// outcomes/PDUs, not per-destination delivery attempts; guarded by radiusLIMu.
type radiusDeliveryStats struct {
	CounterEpoch                                                                                    string
	CountersSaturated                                                                               bool
	StaleGeneration, EncodingErrors, AllocationErrors, Encoded, QueueAccepted, QueueErrors, Skipped uint64
}

func radiusFileProvenanceEqual(original *offline.PacketProvenance, value offline.PacketProvenance) bool {
	sameCapture := func(a, b gopacket.CaptureInfo) bool {
		return a.Timestamp.Equal(b.Timestamp) && a.CaptureLength == b.CaptureLength && a.Length == b.Length && a.InterfaceIndex == b.InterfaceIndex
	}
	if original.Context != value.Context || original.SourcePath != value.SourcePath || original.SourceIndex != value.SourceIndex || original.PhysicalOrdinal != value.PhysicalOrdinal || original.LogicalSequence != value.LogicalSequence || original.Derived != value.Derived || original.OriginalLinkType != value.OriginalLinkType || original.EffectiveLinkType != value.EffectiveLinkType || !sameCapture(original.OriginalCapture, value.OriginalCapture) || !sameCapture(original.EffectiveCapture, value.EffectiveCapture) {
		return false
	}
	if original.ViewRecipe == nil || value.ViewRecipe == nil {
		return original.ViewRecipe == nil && value.ViewRecipe == nil
	}
	return original.ViewRecipe.Version == value.ViewRecipe.Version && slices.Equal(original.ViewRecipe.Steps, value.ViewRecipe.Steps)
}

// radiusFileOwnerKey preserves the joined capture's clock identity independently
// of each file namespace. Components use the existing delimiter-safe encoding.
func radiusFileOwnerKey(continuity, node, session, physicalEpoch string) string {
	encode := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	return "radius-file/" + encode(continuity) + "/" + encode(node) + "/" + encode(session) + "/" + encode(physicalEpoch)
}
