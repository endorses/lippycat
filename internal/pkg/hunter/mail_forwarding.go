//go:build hunter || all

package hunter

import (
	"fmt"
	"sort"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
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
	return h.forwardRetainedPacket(info, metadata, nil)
}

// forwardSelectedEmailPacket preserves capture-time selecting evidence until the
// producer seals custody. Ordinary predicate lifetimes never become signed
// capture artifacts or acquire authorization from transported metadata.
func (h *Hunter) forwardSelectedEmailPacket(info capture.PacketInfo, metadata *data.PacketMetadata, selection mailPacketSelection, localGuard func() bool, release ...func()) error {
	protocol := "SMTP"
	if metadata.GetProtocol() == "POP3" || metadata.GetProtocol() == "IMAP" {
		protocol = metadata.GetProtocol()
	}
	// Singular completed metadata requires exactly one semantic owner. Raw IP
	// selection without an owner and shared originals carry flow metadata only.
	if len(selection.owners) != 1 {
		metadata = &data.PacketMetadata{}
	}
	flow, _ := protocolmeta.EnrichForReassembly(info.Packet)
	if flow != nil {
		if metadata != nil {
			metadata = proto.Clone(metadata).(*data.PacketMetadata)
		} else {
			metadata = &data.PacketMetadata{}
		}
		metadata.SrcIp, metadata.DstIp = flow.SrcIp, flow.DstIp
		metadata.SrcPort, metadata.DstPort, metadata.Transport = flow.SrcPort, flow.DstPort, flow.Transport
		metadata.Protocol = protocol
	}
	return h.forwardRetainedPacket(info, metadata, func(env *pipeline.PacketEnvelope) bool {
		env.LocalSelection = &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet(selection.direct), Owners: make([]pipeline.SelectionTokenSet, len(selection.owners))}
		for i, owner := range selection.owners {
			env.LocalSelection.Owners[i] = pipeline.SelectionTokenSet(owner)
		}
		env.LocalSelection = env.LocalSelection.Clone()
		if selection.unfiltered != ([32]byte{}) {
			if env.LocalSelection.Direct == nil {
				env.LocalSelection.Direct = make(pipeline.SelectionTokenSet)
			}
			env.LocalSelection.Direct[unfilteredSelection] = selection.unfiltered
		}
		if h.applicationFilter == nil || localGuard != nil && !localGuard() {
			return false
		}
		matched, direct, inherited := h.applicationFilter.currentMailPacketSelection(selection)
		if !matched {
			return false
		}
		ids := append(append([]string(nil), direct...), inherited...)
		sort.Strings(ids)
		env.MatchedFilterIDs = ids
		if len(ids) > 0 {
			env.Stages = env.Stages.With(pipeline.StageFiltered)
		}
		env.DirectMatchedFilterIDs = direct
		env.InheritedMatchedFilterIDs = inherited
		return true
	}, release...)
}

func (h *Hunter) forwardRetainedPacket(info capture.PacketInfo, metadata *data.PacketMetadata, selection func(*pipeline.PacketEnvelope) bool, release ...func()) error {
	// Until admission transfers the envelope, every local error still belongs
	// to this caller. The producer owns release even when it rejects admission.
	var releaseSelection func()
	if len(release) > 0 {
		releaseSelection = release[0]
	}
	transferred := false
	defer func() {
		if !transferred && releaseSelection != nil {
			releaseSelection()
		}
	}()
	if info.Packet == nil {
		return fmt.Errorf("cannot forward nil retained packet")
	}
	manager := h.reliablePacketProducer()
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
		return fmt.Errorf("normalize retained packet metadata: %w", err)
	}
	env.Source.ObservationDomain, env.Source.ObservationDomainKnown = scope.ObservationDomain()
	if !env.Source.ObservationDomainKnown {
		env.Source.ObservationDomain, env.Source.ObservationDomainKnown = h.captureObservationDomain(info.Interface)
	}
	if selection != nil {
		env.CurrentCaptureSelection = func() bool { return selection(env) }
	}
	env.ReleaseCaptureSelection = releaseSelection
	transferred = true
	full, err := manager.AddObservedPacket(env)
	if err != nil {
		return err
	}
	if full {
		manager.SendBatch()
	}
	return nil
}
