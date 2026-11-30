//go:build hunter || all

package hunter

import (
	"context"
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
)

// RecordEmailLoss keeps semantic loss notices separate from the known number
// of retained or incoming originals lost at the email buffer boundary. Transport
// failures are counted by the producer and never reported a second time here.
func (h *Hunter) RecordEmailLoss(reason string, packets uint64) {
	if h.statsCollector == nil {
		return
	}
	h.statsCollector.IncrementAnalysisLoss(1)
	h.statsCollector.IncrementQueueLoss(packets)
}

// ForwardEmailPacket retains original source identity through the same observed
// packet producer and current capture-policy checks used by immediate forwarding.
func (h *Hunter) ForwardEmailPacket(info capture.PacketInfo, metadata *data.PacketMetadata) error {
	return h.forwardRetainedPacket(info, metadata, nil)
}

func (h *Hunter) forwardRetainedPacket(info capture.PacketInfo, metadata *data.PacketMetadata, selection func(*pipeline.PacketEnvelope) bool, release ...func()) error {
	// Until admission transfers the envelope, every local error still belongs
	// to this caller. The producer owns release even when it rejects admission.
	var releaseSelection func()
	if len(release) > 0 {
		releaseSelection = release[0]
	}
	return h.forwardRetainedPacketWithContext(nil, info, metadata, selection, releaseSelection)
}

func (h *Hunter) forwardRetainedPacketWithContext(ctx context.Context, info capture.PacketInfo, metadata *data.PacketMetadata, selection func(*pipeline.PacketEnvelope) bool, releaseSelection func()) error {
	transferred := false
	defer func() {
		if !transferred && releaseSelection != nil {
			releaseSelection()
		}
	}()
	if info.Packet == nil {
		return fmt.Errorf("cannot forward nil retained packet")
	}
	manager := h.packetProducerForCallback()
	if manager == nil {
		return fmt.Errorf("forwarding manager not initialized")
	}
	kind := pipeline.SourceLiveCapture
	scope := info.ObservationScope
	if !scope.Available() {
		scope = capture.PacketObservationScope(info.Packet)
	}
	if info.SourcePath != "" || info.Provenance != nil || scope.InputFile() != "" {
		kind = pipeline.SourcePCAPReplay
	}
	env := captureadapter.FromPacketInfo(info, kind)
	env.Source.NodeID = h.config.HunterID
	env.Stages = env.Stages.With(pipeline.StageAnalyzed)
	env.Source.ObservationDomain, env.Source.ObservationDomainKnown = scope.ObservationDomain()
	if !env.Source.ObservationDomainKnown {
		env.Source.ObservationDomain, env.Source.ObservationDomainKnown = h.captureObservationDomain(info.Interface)
	}
	if selection != nil {
		env.CurrentCaptureSelection = func() bool { return selection(env) }
	}
	env.ReleaseCaptureSelection = releaseSelection
	transferred = true
	if ctx != nil {
		return manager.PublishDetachedRetainedPacket(ctx, env, metadata)
	}
	full, err := manager.AddObservedPacketWithPreparation(env, func() error {
		if err := grpcadapter.SetMetadataWithPool(env, metadata, h.forwardingPayloadPool); err != nil {
			return fmt.Errorf("normalize retained packet metadata: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if full {
		manager.SendBatch()
	}
	return nil
}
