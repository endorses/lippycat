//go:build processor || tap || all

package processor

import (
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// Native normalization retains the established enrichment -> RADIUS -> events
// order. Carriers cannot supply a capture clock; native packet layers and the
// independently validated observation keep exact time on their existing owners.
func (p *Processor) normalizeNativeRADIUS(batch *source.PacketBatch, packets []*data.CapturedPacket) {
	p.radiusMu.Lock()
	defer p.radiusMu.Unlock()
	for i, packet := range packets {
		envelope := batch.Envelopes[i]
		domain := clockdomain.Live
		if envelope.Source.Kind == pipeline.SourcePCAPReplay {
			domain = clockdomain.Replay
		}
		if p.radiusCapture != nil && envelope.Source.ObservationTimeKnown {
			p.radiusCapture.AdvanceDomain(domain, envelope.Source.ObservationTime)
		}
		observation := envelope.RADIUS
		claimed := observation != nil || envelope.RADIUSValidationError != nil
		if observation == nil {
			if p.radiusCapture == nil {
				var err error
				p.radiusCapture, err = radius.NewCaptureProcessor(radius.CaptureScope{OriginNodeID: "processor:" + p.config.ProcessorID, SourceID: "legacy"})
				if err != nil {
					logger.Error("Initialize native RADIUS observations", "error", err)
					continue
				}
			}
			if envelope.Source.ObservationTimeKnown {
				p.radiusCapture.AdvanceDomain(domain, envelope.Source.ObservationTime)
			}
			sourceID := fmt.Sprintf("%d:%s:%d:%d:%s", len(batch.SourceID), batch.SourceID, envelope.Source.InterfaceIndex, len(envelope.Source.InterfaceName), envelope.Source.InterfaceName)
			if envelope.Source.PacketProvenance != nil && envelope.Source.PacketProvenance.Context.TimestampMissing {
				observation = p.radiusCapture.ProcessUnclockedDomain(domain, envelope.Packet(), envelope.LinkType, sourceID, nil)
			} else if domain == clockdomain.Live && envelope.CaptureTime.IsZero() && !envelope.Source.ObservationTimeKnown {
				observation = p.radiusCapture.Process(envelope.Packet(), envelope.LinkType, sourceID, nil)
			} else {
				observation = p.radiusCapture.ProcessDomain(domain, envelope.Packet(), envelope.LinkType, sourceID, nil)
			}
		}
		if observation != nil || claimed {
			packet.MatchedFilterIds, packet.DirectMatchedFilterIds, packet.InheritedMatchedFilterIds = nil, nil, nil
		}
		envelope.RADIUS = observation
		if observation == nil {
			continue
		}
		envelope.RADIUSValidationError = nil
		// This annotation is needed only by optional wire packet sinks. Native event
		// analysis consumes envelope.RADIUS and never derives time from this value.
		missing := envelope.Source.PacketProvenance != nil && envelope.Source.PacketProvenance.Context.TimestampMissing
		if err := grpcadapter.RADIUSWireTimes(observation, missing); err != nil {
			envelope.RADIUSValidationError = err
			packet.Radius = nil
		} else {
			packet.Radius = grpcadapter.RADIUSToProto(observation)
		}
		if packet.Metadata == nil {
			packet.Metadata = &data.PacketMetadata{}
		}
		m := types.RADIUSMetadataFromObservation(observation)
		packet.Metadata.Protocol, packet.Metadata.Info = "RADIUS", m.Summary()
		packet.Metadata.SrcIp, packet.Metadata.DstIp = observation.Endpoints.Source.Addr().String(), observation.Endpoints.Destination.Addr().String()
		packet.Metadata.SrcPort, packet.Metadata.DstPort = uint32(observation.Endpoints.Source.Port()), uint32(observation.Endpoints.Destination.Port())
		packet.Metadata.Transport = "udp"
		packet.Metadata.Sip, packet.Metadata.Rtp = nil, nil
		packet.Metadata.Dns, packet.Metadata.Email, packet.Metadata.Tls, packet.Metadata.Http = nil, nil, nil, nil
	}
}
