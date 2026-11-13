//go:build processor || tap || all

package processor

import (
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
)

func (p *Processor) prepareProcessingProjection(batch *source.PacketBatch, events bool) (*data.PacketBatch, error) {
	projection, err := batch.ToProcessingProtoBatchE()
	if err != nil {
		return nil, fmt.Errorf("prepare exact packet projection: %w", err)
	}
	if _, err := validatePreparedPacketFacts(batch, projection.Packets); err != nil {
		return nil, fmt.Errorf("validate exact packet projection: %w", err)
	}
	if events {
		if err := p.preparePreparedProtocolEvents(batch, projection.Packets); err != nil {
			return nil, fmt.Errorf("prepare protocol event batch: %w", err)
		}
	}
	return projection, nil
}

// refreshPreparedAnnotations never reimports transport timestamp placeholders
// or replaces an envelope's exact RADIUS observation or physical byte owner.
// Decode all annotations first so a malformed suffix cannot partly refresh it.
func refreshPreparedAnnotations(batch *source.PacketBatch, packets []*data.CapturedPacket) error {
	if _, err := validatePreparedPacketFacts(batch, packets); err != nil {
		return err
	}
	annotations := make([]*pipeline.PacketEnvelope, len(packets))
	for i, packet := range packets {
		annotation := &data.CapturedPacket{Metadata: packet.Metadata, TlsKeys: packet.TlsKeys,
			MatchedFilterIds: packet.MatchedFilterIds, DirectMatchedFilterIds: packet.DirectMatchedFilterIds,
			InheritedMatchedFilterIds: packet.InheritedMatchedFilterIds,
			CaptureSelectionProof:     packet.CaptureSelectionProof, LearnedCaptureEvidence: packet.LearnedCaptureEvidence}
		annotations[i] = &pipeline.PacketEnvelope{}
		if err := grpcadapter.ApplyCapturedPacketAnnotations(annotations[i], annotation); err != nil {
			return fmt.Errorf("prepared annotations %d: %w", i, err)
		}
	}
	for i, annotation := range annotations {
		current := batch.Envelopes[i]
		current.Metadata, current.TLSKeys = annotation.Metadata, annotation.TLSKeys
		current.MatchedFilterIDs = annotation.MatchedFilterIDs
		current.DirectMatchedFilterIDs = annotation.DirectMatchedFilterIDs
		current.InheritedMatchedFilterIDs = annotation.InheritedMatchedFilterIDs
		current.CaptureSelectionProof, current.LearnedCaptureEvidence = annotation.CaptureSelectionProof, annotation.LearnedCaptureEvidence
		current.Stages = current.Stages.With(pipeline.StageAnalyzed)
		if len(annotation.MatchedFilterIDs) > 0 {
			current.Stages = current.Stages.With(pipeline.StageFiltered)
		}
	}
	return nil
}
