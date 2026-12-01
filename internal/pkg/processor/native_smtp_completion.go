//go:build processor || tap || all

package processor

import (
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

// UsesNativeSMTPCompletions keeps the existing raw completion path when packet
// dedup or a separately configured file preview owns application admission.
func (p *Processor) UsesNativeSMTPCompletions() bool {
	config := p.config
	if !config.NativeSMTPCompletions || config.SMTPAnalysis == nil || p.packetDuplicates != nil {
		return false
	}
	if logs := config.LogConfig; logs != nil && logs.IncludeEmailBodyPreview &&
		(!config.SMTPAnalysis.CaptureBody || config.SMTPAnalysis.MaxBodySize != logs.EmailBodyPreviewMaxBytes) {
		return false
	}
	return config.UpstreamForwardMode == "events" || shouldEmitStructuredLogs(config)
}

func (p *Processor) ObserveNativeSMTPCompletion(completion email.SMTPCompletion) {
	p.eventAnalysisMu.RLock()
	defer p.eventAnalysisMu.RUnlock()
	if !p.UsesNativeSMTPCompletions() || p.ctx == nil || p.ctx.Err() != nil ||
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
	if err := p.eventRuntime.ObserveSelectedNativeSMTP(eventSource, completion); err != nil {
		logger.Warn("Failed to analyze selected native SMTP completion", "source_id", local.SourceID(), "error", err)
	}
}
