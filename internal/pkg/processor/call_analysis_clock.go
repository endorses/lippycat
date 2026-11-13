//go:build processor || tap || all

package processor

import (
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

// Each consumer advances only when it reaches this record. Advancing the whole
// batch before its first packet would age queued work using a future record.
func (p *Processor) replayCallObservation(batch *source.PacketBatch, index int) (string, time.Time, bool) {
	if batch == nil || !batch.HistoricalReplay || index < 0 || index >= len(batch.Envelopes) || batch.Envelopes[index] == nil {
		return "", time.Time{}, false
	}
	scope := p.rawCallScope(batch)
	if !strings.HasPrefix(scope, "replay/") {
		return "", time.Time{}, false
	}
	observation := batch.Envelopes[index].Source
	if batch.CallAnalysisOwner != "" && observation.PacketProvenance == nil {
		return "", time.Time{}, false
	}
	return scope, observation.ObservationTime, observation.ObservationTimeKnown
}

func (p *Processor) advanceCallAnalysisObservation(batch *source.PacketBatch, index int) {
	scope, at, known := p.replayCallObservation(batch, index)
	if known {
		p.advanceCallAnalysisScope(scope, at)
	}
}

func (p *Processor) advanceCallCorrelationObservation(batch *source.PacketBatch, index int) {
	scope, at, known := p.replayCallObservation(batch, index)
	if known && p.callCorrelator != nil {
		p.callCorrelator.AdvanceCaptureAnalysis(scope, at)
	}
}

func (p *Processor) advanceCallAnalysisScope(scope string, at time.Time) {
	if scope == "" {
		return
	}
	if p.callAggregator != nil {
		p.callAggregator.AdvanceCaptureAnalysis(scope, at)
	}
	if p.sessionOutputManager != nil {
		if monitor, ok := p.sessionOutputManager.monitor.(*CallCompletionMonitor); ok {
			monitor.checkEndedCalls()
			monitor.processPendingClose()
		}
	}
}

// advanceCallAnalysisFinalObservation runs before settled capture finalizers;
// its time is the last valid high-water, never an invented future observation.
func (p *Processor) advanceCallAnalysisFinalObservation(scope string, at time.Time, known bool) {
	if !known {
		return
	}
	p.advanceCallAnalysisScope(scope, at)
	if p.callCorrelator != nil {
		p.callCorrelator.AdvanceCaptureAnalysis(scope, at)
	}
}

// retireCallAnalysisScope runs after capture finalizers have settled. Call
// snapshots remain available, but no later pass may reuse its analysis clocks.
func (p *Processor) retireCallAnalysisScope(scope string) {
	if scope == "" {
		return
	}
	if p.callAggregator != nil {
		p.callAggregator.FinishCaptureAnalysis(scope)
	}
	if p.callCorrelator != nil {
		p.callCorrelator.FinishCaptureAnalysis(scope)
	}
}
