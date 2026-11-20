//go:build processor || tap || all

package processor

import (
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
)

// forwardingSnapshot never creates a diagnostic lifetime on a status read.
func (p *Processor) forwardingSnapshot() *management.ForwardingCounters {
	if p.forwardingCounters == nil {
		return nil
	}
	return p.forwardingCounters.Snapshot()
}

// forwardingEventLosses keeps legacy native projections on the same processor
// lifetime even between router generations. Packet-drop overflow is unrelated.
func (p *Processor) forwardingEventLosses() upstream.LossSnapshot {
	if value := p.forwardingSnapshot(); value != nil {
		return upstream.LossSnapshot{
			Capture:           value.CaptureEventLossObservations,
			Analysis:          value.AnalysisEventLossObservations,
			Queue:             value.QueueEventLossObservations,
			UnsupportedKind:   value.UnsupportedEventLossObservations,
			Transport:         value.TransportEventLossObservations,
			CountersSaturated: value.CaptureEventLossSaturated || value.AnalysisEventLossSaturated || value.QueueEventLossSaturated || value.UnsupportedEventLossSaturated || value.TransportEventLossSaturated,
		}
	}
	if p.upstreamEventRouter != nil {
		return p.upstreamEventRouter.Losses()
	}
	return upstream.LossSnapshot{}
}

// recordVIFInjectionError preserves existing mixed error-observation units and
// private processor lifetime. These are not published as packet loss counts.
func (p *Processor) recordVIFInjectionError() {
	counterutil.Add(&p.vifInjectionErrors, 1, &p.vifInjectionErrorsSaturated)
}
