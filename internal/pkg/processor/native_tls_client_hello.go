//go:build processor || tap || all

package processor

import (
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/tls"
)

// UsesNativeTLSClientHellos preserves packet-level acceptance with dedup enabled.
func (p *Processor) UsesNativeTLSClientHellos() bool {
	return p.config.NativeTLSClientHellos && p.config.TLSAnalysis != nil && p.packetDuplicates == nil &&
		(p.config.UpstreamForwardMode == "events" || shouldEmitStructuredLogs(p.config))
}

func (p *Processor) ObserveNativeTLSClientHello(completion tls.ClientHelloCompletion) {
	p.eventAnalysisMu.RLock()
	defer p.eventAnalysisMu.RUnlock()
	if !p.UsesNativeTLSClientHellos() || p.ctx == nil || p.ctx.Err() != nil ||
		p.eventRuntime == nil || !p.wantsEventAnalysisLocked() || p.filterProcessingBlocked() {
		return
	}
	local, ok := p.packetSource.(*source.LocalSource)
	if !ok || local.IsFiniteReplay() != completion.Replay {
		return
	}
	epoch := local.CaptureActivationEpoch()
	if completion.Replay {
		epoch = local.CurrentCaptureEpoch()
	}
	if epoch != "" && epoch != completion.Scope.CaptureEpoch() {
		return
	}
	producer, provenance := p.eventSource(local.SourceID())
	eventSource := eventanalysis.Source{NodeID: producer, CaptureSource: provenance.CaptureSource,
		ProcessorNodeIDs: provenance.ProcessorNodeIDs, CaptureScope: events.CaptureScopeFiltered, Partial: true}
	if err := p.eventRuntime.ObserveSelectedNativeTLSClientHello(eventSource, completion); err != nil {
		logger.Warn("Failed to analyze selected native TLS ClientHello", "source_id", local.SourceID(), "error", err)
	}
}
