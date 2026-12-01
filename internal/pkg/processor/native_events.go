//go:build processor || tap || all

package processor

import (
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetdedup"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

func nativeEventBatch(batch *source.PacketBatch) bool {
	if len(batch.Envelopes) == 0 {
		return false
	}
	for _, e := range batch.Envelopes {
		if e == nil || e.Source.Kind != pipeline.SourceLiveCapture && e.Source.Kind != pipeline.SourcePCAPReplay {
			return false
		}
	}
	return true
}

func nativeEventCarriers(batch *source.PacketBatch, semantic bool) ([]*data.CapturedPacket, error) {
	packets := make([]*data.CapturedPacket, len(batch.Envelopes))
	for i, e := range batch.Envelopes {
		carrier, err := grpcadapter.NativeCapturedPacketCarrier(e, semantic)
		if err != nil {
			return nil, fmt.Errorf("native packet %d: %w", i, err)
		}
		packets[i] = carrier
	}
	return packets, nil
}

// Keep central analyzer annotations on the existing owner without re-importing
// wire time or Original storage. Native RADIUS is independently validated with
// its exact capture time; the protobuf carrier intentionally has no such axis.
func retainNativeEventAnnotations(batch *source.PacketBatch, packets []*data.CapturedPacket) error {
	for i, packet := range packets {
		current := batch.Envelopes[i]
		radius, radiusErr := current.RADIUS, current.RADIUSValidationError
		// Import annotations without copying protobuf message state or narrowing
		// native RADIUS/time through a transport packet.
		annotation := &data.CapturedPacket{
			Metadata: packet.Metadata, TlsKeys: packet.TlsKeys,
			MatchedFilterIds: packet.MatchedFilterIds, DirectMatchedFilterIds: packet.DirectMatchedFilterIds,
			InheritedMatchedFilterIds: packet.InheritedMatchedFilterIds,
			CaptureSelectionProof:     packet.CaptureSelectionProof, LearnedCaptureEvidence: packet.LearnedCaptureEvidence,
			PacketViewRecipe: packet.PacketViewRecipe,
		}
		if err := grpcadapter.ApplyCapturedPacketAnnotations(current, annotation); err != nil {
			return fmt.Errorf("native annotations %d: %w", i, err)
		}
		current.RADIUS, current.RADIUSValidationError = radius, radiusErr
		if packet.Metadata == nil {
			current.Metadata = nil
		}
		current.Stages = current.Stages.With(pipeline.StageAnalyzed)
	}
	return nil
}

func (p *Processor) emitConsumerNativeProtocolEvents(batch *source.PacketBatch) {
	p.eventAnalysisMu.RLock()
	defer p.eventAnalysisMu.RUnlock()
	if p.eventRuntime == nil || !p.wantsEventAnalysisLocked() {
		return
	}
	producer, provenance := p.eventSource(batch.SourceID)
	eventSource := eventanalysis.Source{NodeID: producer, CaptureSource: provenance.CaptureSource, ProducerSessionID: batch.ProducerSessionID, CaptureEpoch: batch.CaptureEpoch, ProcessorNodeIDs: provenance.ProcessorNodeIDs}
	if local, ok := p.packetSource.(*source.LocalSource); ok && batch.SourceID == local.SourceID() {
		eventSource.NativeTCPDNSCompleted = p.UsesNativeTCPDNSCompletions()
		eventSource.NativeHTTPRequests = p.UsesNativeHTTPRequests()
		eventSource.NativeSMTPCompletions = p.UsesNativeSMTPCompletions()
		eventSource.NativeTLSClientHellos = p.UsesNativeTLSClientHellos()
	}
	if p.packetDuplicates == nil {
		if err := p.eventRuntime.ObserveEnvelopes(eventSource, batch.Envelopes); err != nil {
			logger.Warn("Failed to analyze native protocol events", "source_id", batch.SourceID, "error", err)
		}
		return
	}
	var selected []*pipeline.PacketEnvelope
	var claims []*packetdedup.Claim
	for i, e := range batch.Envelopes {
		claim, include := p.beginPacketConsumer(batch, i, "analysis/events")
		if !include {
			continue
		}
		selected = append(selected, e)
		claims = append(claims, claim)
	}
	if len(selected) == 0 {
		return
	}
	accepted, err := p.eventRuntime.ObserveEnvelopesAccepted(eventSource, selected)
	for i, claim := range claims {
		finishPacketConsumer(claim, i < len(accepted) && accepted[i])
	}
	if err != nil {
		logger.Warn("Failed to analyze native protocol events", "source_id", batch.SourceID, "error", err)
	}
}

// UsesNativeTCPDNSCompletions keeps the packet-based path when the operator
// selects duplicate suppression at its existing independent acceptance point.
func (p *Processor) UsesNativeTCPDNSCompletions() bool {
	return p.config.NativeTCPDNSCompletions && p.packetDuplicates == nil
}

// WantsNativeTCPDNSCompletions lets finite capture avoid draining packets
// when no current sink or canonical notice authority needs event analysis.
func (p *Processor) WantsNativeTCPDNSCompletions() bool {
	return p.UsesNativeTCPDNSCompletions() && !p.filterProcessingBlocked() && p.wantsEventAnalysis()
}

func (p *Processor) ObserveNativeTCPDNSCompletion(info capture.PacketInfo, message dns.PacketMessage, filtered bool, retentionAt time.Time) {
	p.eventAnalysisMu.RLock()
	defer p.eventAnalysisMu.RUnlock()
	if !p.UsesNativeTCPDNSCompletions() || p.ctx == nil || p.ctx.Err() != nil ||
		p.eventRuntime == nil || !p.wantsEventAnalysisLocked() || p.filterProcessingBlocked() {
		return
	}
	local, ok := p.packetSource.(*source.LocalSource)
	if !ok || local.IsFiniteReplay() && local.CurrentCaptureEpoch() != message.ObservationScope.CaptureEpoch() {
		return
	}
	producer, provenance := p.eventSource(local.SourceID())
	eventSource := eventanalysis.Source{NodeID: producer, CaptureSource: provenance.CaptureSource,
		ProcessorNodeIDs: provenance.ProcessorNodeIDs, CaptureScope: events.CaptureScopeFull, Partial: filtered}
	if filtered {
		eventSource.CaptureScope = events.CaptureScopeFiltered
	}
	if err := p.eventRuntime.ObserveSelectedNativeTCPDNS(eventSource, info, message, retentionAt); err != nil {
		logger.Warn("Failed to analyze selected native TCP DNS message", "source_id", local.SourceID(), "error", err)
	}
}
