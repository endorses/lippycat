//go:build hunter || all

package hunter

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"google.golang.org/protobuf/proto"
)

// forwardSelectedHTTPPacket carries original-local and completed-owner evidence
// through producer acceptance and sealing. The producer owns release on return.
func (h *Hunter) forwardSelectedHTTPPacket(info capture.PacketInfo, metadata *data.PacketMetadata, selection httpPacketSelection, guard func() bool, release func()) error {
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
		if len(selection.owners) > 0 {
			metadata.Protocol = "HTTP"
		} else {
			metadata.Protocol = "TCP"
		}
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
		if h.applicationFilter == nil || guard != nil && !guard() {
			return false
		}
		matched, direct, inherited := h.applicationFilter.currentHTTPPacketSelection(selection)
		if !matched {
			return false
		}
		ids := append(append([]string(nil), direct...), inherited...)
		sort.Strings(ids)
		env.MatchedFilterIDs = ids
		env.DirectMatchedFilterIDs, env.InheritedMatchedFilterIDs = direct, inherited
		if len(ids) > 0 {
			env.Stages = env.Stages.With(pipeline.StageFiltered)
		}
		return true
	}, release)
}

// RecordHTTPLoss reports reconstruction loss separately from transport failures.
func (h *Hunter) RecordHTTPLoss(reason string, packets uint64) {
	if h.statsCollector == nil {
		return
	}
	h.statsCollector.IncrementAnalysisLoss(1)
	h.statsCollector.IncrementQueueLoss(packets)
}

// finishCaptureProtocols preserves the capture owner through reconnect, then
// joins native EOF before the producer's final seal at capture shutdown.
func (h *Hunter) finishCaptureProtocols(sourceEnded bool) {
	if sourceEnded && h.captureManager != nil && h.captureManager.IsOffline() {
		if at, known := h.captureManager.FinalObservationTime(); known {
			var err error
			if recorder, ok := h.packetProcessor.(interface{ RecordFinalReplayObservation(time.Time) error }); ok {
				// Async SIP owners apply the final clock only after native EOF
				// makes queued gap pages reachable and their callbacks drain.
				err = recorder.RecordFinalReplayObservation(at)
			} else if observer, ok := h.packetProcessor.(interface{ AdvanceReplayObservation(time.Time) error }); ok {
				err = observer.AdvanceReplayObservation(at)
			}
			if err != nil {
				h.failPolicyBoundary(fmt.Errorf("advance final protocol observation: %w", err))
			}
		}
	}
	if h.ownedHTTPProcessor != nil && (sourceEnded || h.ctx != nil && h.ctx.Err() != nil) {
		h.ownedHTTPProcessor.FinishCapture()
	}
	if sourceEnded || h.ctx != nil && h.ctx.Err() != nil {
		if finisher, ok := h.packetProcessor.(interface{ FinishCapture(context.Context) error }); ok {
			if err := finisher.FinishCapture(h.ctx); err != nil {
				h.failPolicyBoundary(fmt.Errorf("finish capture protocols: %w", err))
			}
		}
	}
}
