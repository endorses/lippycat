//go:build processor || tap || all

package processor

import (
	"crypto/rand"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

type localPacketBatchReport struct {
	source     *source.LocalSource
	activation string
	ownerEpoch string
	arrival    time.Time
	report     *management.PacketBatchReport
}

func reportBatchReplay(current bool) management.PacketBatchReplay {
	if current {
		return management.PacketBatchReplay_PACKET_BATCH_REPLAY_DECLARED_CURRENT
	}
	return management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL
}

func reportPacketBatchError(err error) {
	if err != nil {
		// Diagnostic publication never changes accepted traffic or custody.
		logger.Debug("Packet batch diagnostic owner retired", "error", err)
	}
}

func (p *Processor) recordLocalPacketBatchReport(local *source.LocalSource, batch *source.PacketBatch, receivedAt time.Time) {
	if batch == nil || batch.ReplayPassBoundary != nil || p.packetSource != local || batch.SourceID != local.SourceID() {
		return
	}
	activation := local.CaptureActivationEpoch()
	if activation == "" || batch.CaptureEpoch != "" && batch.CaptureEpoch != activation {
		return
	}
	if len(batch.Envelopes) == 0 && batch.CaptureEpoch == "" {
		return // A legacy empty control has no captured activation evidence.
	}
	for _, envelope := range batch.Envelopes {
		if envelope == nil {
			return
		}
		epoch := envelope.Source.CaptureEpoch
		physical := envelope.Source.ObservationScope.CaptureEpoch()
		if epoch != "" && physical != "" && epoch != physical {
			return
		}
		if epoch == "" {
			epoch = physical
		}
		if epoch != activation {
			return
		}
	}
	replay := management.PacketBatchReplay_PACKET_BATCH_REPLAY_UNKNOWN
	if local.IsFiniteReplay() || batch.HistoricalReplay {
		replay = management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL
	}
	report := batchreport.New(&data.PacketBatch{HunterId: batch.SourceID, ProducerSessionId: batch.ProducerSessionID, CaptureEpoch: batch.CaptureEpoch, Sequence: batch.Sequence, TimestampNs: batch.TimestampNs, Stats: batch.Stats}, management.PacketBatchIngress_PACKET_BATCH_INGRESS_LOCAL, local.SourceID(), receivedAt, replay, nil)
	p.localBatchReportMu.Lock()
	defer p.localBatchReportMu.Unlock()
	if p.packetSource != local || local.CaptureActivationEpoch() != activation {
		return
	}
	owner := &p.localBatchReport
	if owner.source != local || owner.activation != activation {
		*owner = localPacketBatchReport{source: local, activation: activation, ownerEpoch: rand.Text()}
	}
	if receivedAt.Before(owner.arrival) {
		return
	}
	owner.arrival = receivedAt
	report.OwnerEpoch = owner.ownerEpoch
	owner.report = report
}

// packetBatchReports samples existing report owners only. It never refreshes
// receive time, source statistics, receipt contact or capture readiness.
func (p *Processor) packetBatchReports() *management.PacketBatchReportSet {
	result := &management.PacketBatchReportSet{Version: batchreport.Version, ReceiverId: p.config.ProcessorID}
	if p.hunterManager != nil {
		result.Reports = append(result.Reports, p.hunterManager.PacketBatchReports()...)
	}
	if p.downstreamManager != nil {
		result.Reports = append(result.Reports, p.downstreamManager.PacketBatchReports()...)
	}
	p.localBatchReportMu.Lock()
	owner := &p.localBatchReport
	if owner.report != nil && owner.source == p.packetSource && owner.source.CaptureActivationEpoch() == owner.activation {
		result.Reports = append(result.Reports, batchreport.CloneReport(owner.report))
	}
	p.localBatchReportMu.Unlock()
	return result
}
