//go:build hunter || all

package hunter

import (
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"google.golang.org/protobuf/proto"
)

// RecordEmailLoss keeps semantic loss notices separate from the known number
// of retained or incoming originals lost at the email buffer boundary. Transport
// failures are counted by the producer and never reported a second time here.
func (h *Hunter) RecordEmailLoss(reason string, packets uint64) {
	if h.statsCollector == nil {
		return
	}
	h.statsCollector.IncrementAnalysisLoss(1)
	h.statsCollector.IncrementQueueLoss(packets)
}

// ForwardEmailPacket retains original source identity through the same observed
// packet producer and current capture-policy checks used by immediate forwarding.
func (h *Hunter) ForwardEmailPacket(info capture.PacketInfo, metadata *data.PacketMetadata) error {
	return h.forwardEmailPacket(info, metadata, nil)
}

// forwardSelectedEmailPacket preserves capture-time selecting evidence until the
// producer seals custody. Ordinary predicate lifetimes never become signed
// capture artifacts or acquire authorization from transported metadata.
func (h *Hunter) forwardSelectedEmailPacket(info capture.PacketInfo, metadata *data.PacketMetadata, proof, direct capturepolicy.FilterSelectionProof, localGuard func() bool) error {
	flow, _ := protocolmeta.EnrichForReassembly(info.Packet)
	if flow != nil {
		if metadata != nil {
			metadata = proto.Clone(metadata).(*data.PacketMetadata)
		} else {
			metadata = &data.PacketMetadata{}
		}
		metadata.SrcIp, metadata.DstIp = flow.SrcIp, flow.DstIp
		metadata.SrcPort, metadata.DstPort, metadata.Transport = flow.SrcPort, flow.DstPort, flow.Transport
		metadata.Protocol = "SMTP"
	}
	return h.forwardEmailPacket(info, metadata, func(env *pipeline.PacketEnvelope) bool {
		if h.applicationFilter == nil || localGuard != nil && !localGuard() {
			return false
		}
		matched, ids := h.applicationFilter.CurrentSelection(proof)
		if !matched {
			return false
		}
		env.MatchedFilterIDs = ids
		if len(ids) > 0 {
			env.Stages = env.Stages.With(pipeline.StageFiltered)
		}
		env.DirectMatchedFilterIDs = nil
		env.InheritedMatchedFilterIDs = nil
		for _, id := range ids {
			if _, ok := direct[id]; ok {
				env.DirectMatchedFilterIDs = append(env.DirectMatchedFilterIDs, id)
			} else {
				env.InheritedMatchedFilterIDs = append(env.InheritedMatchedFilterIDs, id)
			}
		}
		return true
	})
}

func (h *Hunter) forwardEmailPacket(info capture.PacketInfo, metadata *data.PacketMetadata, selection func(*pipeline.PacketEnvelope) bool) error {
	if info.Packet == nil {
		return fmt.Errorf("cannot forward nil email packet")
	}
	manager := h.packetProducer
	if manager == nil && h.connectionManager != nil {
		manager = h.connectionManager.GetForwardingManager()
	}
	if manager == nil {
		return fmt.Errorf("forwarding manager not initialized")
	}
	kind := pipeline.SourceLiveCapture
	scope := info.ObservationScope
	if !scope.Available() {
		scope = capture.PacketObservationScope(info.Packet)
	}
	if info.SourcePath != "" || info.Provenance != nil || scope.InputFile() != "" {
		kind = pipeline.SourcePCAPReplay
	}
	env := captureadapter.FromPacketInfo(info, kind)
	env.Source.NodeID = h.config.HunterID
	env.Stages = env.Stages.With(pipeline.StageAnalyzed)
	var err error
	env.Metadata, err = grpcadapter.MetadataFromProto(metadata)
	if err != nil {
		return fmt.Errorf("normalize email packet metadata: %w", err)
	}
	env.Source.ObservationDomain, env.Source.ObservationDomainKnown = scope.ObservationDomain()
	if !env.Source.ObservationDomainKnown {
		env.Source.ObservationDomain, env.Source.ObservationDomainKnown = h.captureObservationDomain(info.Interface)
	}
	if selection != nil {
		env.CurrentCaptureSelection = func() bool { return selection(env) }
	}
	full, err := manager.AddObservedPacket(env)
	if err != nil {
		return err
	}
	if full {
		manager.SendBatch()
	}
	return nil
}
