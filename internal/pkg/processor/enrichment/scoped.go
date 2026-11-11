package enrichment

import (
	"encoding/binary"
	"strconv"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

type BatchContext struct {
	Source           pipeline.SourceProvenance
	HistoricalReplay bool
	TrustedOrigin    bool
	LegacyOwner      string
}

func NewOwnedEnricher(owner *detector.ScopedSet) *Enricher { return &Enricher{scoped: owner} }
func key(parts ...string) string {
	var out []byte
	for _, part := range parts {
		out = binary.BigEndian.AppendUint64(out, uint64(len(part)))
		out = append(out, part...)
	}
	return string(out)
}
func (e *Enricher) EnrichObserved(packets []*data.CapturedPacket, envelopes []*pipeline.PacketEnvelope, context BatchContext) error {
	if e.scoped == nil {
		e.Enrich(packets)
		return nil
	}
	return e.enrich(packets, func(index int, pkt *data.CapturedPacket, packet gopacket.Packet) (*signatures.DetectionResult, error) {
		var envelope *pipeline.PacketEnvelope
		if index < len(envelopes) {
			envelope = envelopes[index]
		}
		source := context.Source
		at := time.Unix(0, pkt.TimestampNs)
		if envelope != nil {
			source = envelope.Source
			if source.NodeID == "" {
				source.NodeID = context.Source.NodeID
			}
			if source.ProducerSessionID == "" {
				source.ProducerSessionID = context.Source.ProducerSessionID
			}
			if source.CaptureEpoch == "" {
				source.CaptureEpoch = context.Source.CaptureEpoch
			}
			at = envelope.CaptureTime
			if source.ObservationTimeKnown {
				at = source.ObservationTime
			}
		}
		replay := context.HistoricalReplay || source.Kind == pipeline.SourcePCAPReplay
		timeline, namespace := observationNamespace(source, envelope, packet, context)
		return e.scoped.Detect(namespace, timeline, replay, at, packet)
	})
}
func observationNamespace(source pipeline.SourceProvenance, envelope *pipeline.PacketEnvelope, packet gopacket.Packet, context BatchContext) (string, string) {
	scope := source.ObservationScope
	native := source.Kind == pipeline.SourcePCAPReplay || source.Kind == pipeline.SourceLiveCapture
	var timeline, namespace string
	if native && scope.Available() && scope.CaptureEpoch() != "" {
		timeline = key("native", scope.NodeID(), scope.ProducerSessionID(), scope.CaptureEpoch())
		namespace = key("native", scope.LocalKey())
	} else {
		if context.TrustedOrigin && source.NodeID != "" && source.ProducerSessionID != "" && source.CaptureEpoch != "" {
			timeline = key("origin", source.NodeID, source.ProducerSessionID, source.CaptureEpoch)
		} else {
			timeline = key("legacy-unknown-capture", context.LegacyOwner, source.NodeID)
		}
		// Wire interface zero has no presence, unlike known-zero local scope facts.
		namespace = key("wire-visible-unknown-file", source.NodeID, source.ProducerSessionID, source.CaptureEpoch, source.InterfaceName, strconv.FormatUint(uint64(source.InterfaceIndex), 10), strconv.FormatBool(source.InterfaceIndex != 0), strconv.FormatUint(uint64(source.ObservationDomain), 10), strconv.FormatBool(source.ObservationDomainKnown))
	}
	physical := packet
	prefix, known := capture.PacketEncapsulationScope(packet)
	originalKnown := false
	if envelope != nil && envelope.Original != nil {
		originalKnown = true
		original := envelope.Original
		physical = packetview.DecodeOuter(original.Data(), original.LinkType()).Packet
		prefix, known = capture.OriginalPacketEncapsulation(original)
	} else if native && envelope != nil && envelope.Packet() != nil {
		prefix, known = capture.PacketEncapsulationScope(envelope.Packet())
	}
	version := "unknown"
	switch network := physical.NetworkLayer().(type) {
	case *layers.IPv4:
		if network.Version == 4 && network.IHL >= 5 && len(network.Contents) >= int(network.IHL)*4 {
			version = "4"
		}
	case *layers.IPv6:
		if network.Version == 6 && len(network.Contents) >= 40 {
			version = "6"
		}
	}
	return timeline, key(namespace, "encapsulation", strconv.FormatBool(known), prefix.LocalKey(), version, strconv.FormatBool(originalKnown || native))
}
