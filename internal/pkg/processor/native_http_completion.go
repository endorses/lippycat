//go:build processor || tap || all

package processor

import (
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

// UsesNativeHTTPRequests preserves the existing packet-based acceptance point
// when duplicate suppression is configured.
func (p *Processor) UsesNativeHTTPRequests() bool {
	if !p.config.NativeHTTPRequests || p.config.HTTPAnalysis == nil || p.packetDuplicates != nil {
		return false
	}
	return p.config.UpstreamForwardMode == "events" || shouldEmitStructuredLogs(p.config)
}

func (p *Processor) ObserveNativeHTTPRequest(request httpcapture.RequestCompletion, filtered bool) {
	p.eventAnalysisMu.RLock()
	defer p.eventAnalysisMu.RUnlock()
	if !p.UsesNativeHTTPRequests() || p.ctx == nil || p.ctx.Err() != nil ||
		p.eventRuntime == nil || !p.wantsEventAnalysisLocked() || p.filterProcessingBlocked() {
		return
	}
	local, ok := p.packetSource.(*source.LocalSource)
	if !ok || local.IsFiniteReplay() != request.Replay {
		return
	}
	epoch := local.CaptureActivationEpoch()
	if request.Replay {
		epoch = local.CurrentCaptureEpoch()
	}
	if epoch != "" && epoch != request.Scope.CaptureEpoch() {
		return
	}
	producer, provenance := p.eventSource(local.SourceID())
	filtered = filtered || request.Filtered
	eventSource := eventanalysis.Source{NodeID: producer, CaptureSource: provenance.CaptureSource,
		ProcessorNodeIDs: provenance.ProcessorNodeIDs, CaptureScope: events.CaptureScopeFull, Partial: filtered || request.Partial}
	if filtered {
		eventSource.CaptureScope = events.CaptureScopeFiltered
	}
	if err := p.eventRuntime.ObserveSelectedNativeHTTPRequest(eventSource, request); err != nil {
		logger.Warn("Failed to analyze selected native HTTP request", "source_id", local.SourceID(), "error", err)
	}
}
