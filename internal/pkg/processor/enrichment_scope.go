//go:build processor || tap || all

package processor

import (
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/enrichment"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"strconv"
)

func (p *Processor) nextEnrichmentOwner() string {
	return strconv.FormatUint(p.enrichmentOwnerSequence.Add(1), 10)
}
func (p *Processor) enrichPacketBatch(batch *source.PacketBatch, packets []*data.CapturedPacket) error {
	legacy := batch.DetectionOwner
	if legacy == "" {
		legacy = p.nextEnrichmentOwner()
	}
	return p.enricher.EnrichObserved(packets, batch.Envelopes, enrichment.BatchContext{OfflineProvenanceVersion: batch.OfflineProvenanceVersion, Source: pipeline.SourceProvenance{NodeID: batch.SourceID, ProducerSessionID: batch.ProducerSessionID, CaptureEpoch: batch.CaptureEpoch}, HistoricalReplay: batch.HistoricalReplay, TrustedOrigin: batch.MediaSourceTrusted, LegacyOwner: legacy})
}
