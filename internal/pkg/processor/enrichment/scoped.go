package enrichment

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/proto"
)

type BatchContext struct {
	OfflineProvenanceVersion uint32
	Source                   pipeline.SourceProvenance
	HistoricalReplay         bool
	TrustedOrigin            bool
	LegacyOwner              string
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
	// Validate the complete batch before metadata or detector caches can change.
	if err := validateObservedPackets(packets, envelopes, context.OfflineProvenanceVersion); err != nil {
		return err
	}
	decode := func(pkt *data.CapturedPacket) (gopacket.Packet, error) {
		if pkt != nil && pkt.OfflineProvenance != nil {
			packet, _, err := packetwire.AnalysisPacketWithOfflineProvenance(pkt)
			return packet, err
		}
		return packetwire.AnalysisPacket(pkt)
	}
	if e.scoped == nil {
		if e.detector == nil {
			return nil
		}
		return e.enrichDecoded(packets, func(index int, pkt *data.CapturedPacket, packet gopacket.Packet) (*signatures.DetectionResult, error) {
			if pkt.OfflineProvenance != nil {
				source := envelopes[index].Source
				return e.detector.DetectObserved(source.ObservationTime, source.ObservationTimeKnown, packet), nil
			}
			return e.detector.Detect(packet), nil
		}, decode)
	}
	return e.enrichDecoded(packets, func(index int, pkt *data.CapturedPacket, packet gopacket.Packet) (*signatures.DetectionResult, error) {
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
		file := decodedFileObservation(source, envelope)
		if file && packet.Metadata() != nil {
			// Detect observes the analysis packet again. Keep that local decode
			// on the exact effective time rather than a legacy wire placeholder.
			packet.Metadata().Timestamp = envelope.CaptureTime
		}
		replay := context.HistoricalReplay || source.Kind == pipeline.SourcePCAPReplay || file
		timeline, namespace := observationNamespace(source, envelope, packet, context)
		if pkt.OfflineProvenance != nil {
			return e.scoped.DetectObserved(namespace, timeline, replay, at, source.ObservationTimeKnown, packet)
		}
		return e.scoped.Detect(namespace, timeline, replay, at, packet)
	}, decode)
}

func validateObservedPackets(packets []*data.CapturedPacket, envelopes []*pipeline.PacketEnvelope, version uint32) error {
	if version > packetwire.OfflineProvenanceVersion {
		return fmt.Errorf("unsupported enrichment offline provenance version %d", version)
	}
	for index, pkt := range packets {
		if version == 0 {
			if err := packetwire.RejectOfflineProvenancePacket(pkt); err != nil {
				return fmt.Errorf("enrichment packet %d: %w", index, err)
			}
			continue
		}
		if err := packetwire.ValidateOfflineProvenanceBatchHeaders(&data.PacketBatch{Packets: []*data.CapturedPacket{pkt}}, version); err != nil {
			return err
		}
		if pkt == nil || pkt.OfflineProvenance == nil {
			continue
		}
		if _, _, err := packetwire.AnalysisPacketWithOfflineProvenance(pkt); err != nil {
			return fmt.Errorf("enrichment packet %d: %w", index, err)
		}
		if index >= len(envelopes) || envelopes[index] == nil {
			return fmt.Errorf("enrichment packet %d: decoded file envelope required", index)
		}
		envelope := envelopes[index]
		expected, err := grpcadapter.FromCapturedPacketWithOfflineProvenance(pkt, envelope.Source)
		if err != nil {
			return fmt.Errorf("enrichment packet %d envelope decode: %w", index, err)
		}
		if expected.Source.ObservationScope.LocalKey() != envelope.Source.ObservationScope.LocalKey() {
			return fmt.Errorf("enrichment packet %d: file scope differs from checked packet", index)
		}
		encoded, err := grpcadapter.ToCapturedPacketWithOfflineProvenance(envelope)
		if err != nil {
			return fmt.Errorf("enrichment packet %d envelope: %w", index, err)
		}
		if !proto.Equal(encoded.OfflineProvenance, pkt.OfflineProvenance) || !proto.Equal(encoded.PacketViewRecipe, pkt.PacketViewRecipe) || !bytes.Equal(encoded.Data, pkt.Data) || encoded.TimestampNs != pkt.TimestampNs || encoded.LinkType != pkt.LinkType || encoded.InterfaceIndex != pkt.InterfaceIndex || encoded.CaptureLength != pkt.CaptureLength || encoded.OriginalLength != pkt.OriginalLength {
			return fmt.Errorf("enrichment packet %d: file envelope differs from checked packet", index)
		}
	}
	return nil
}

// Explicitly decoded file facts restrict analysis to a replay timeline. They do
// not turn a remote transport into a native capture or authorize its contents.
func decodedFileObservation(source pipeline.SourceProvenance, envelope *pipeline.PacketEnvelope) bool {
	if source.Kind == pipeline.SourcePCAPReplay || source.Kind == pipeline.SourceLiveCapture || envelope == nil || source.PacketProvenance == nil || !source.ObservationScope.Available() {
		return false
	}
	_, known := source.ObservationScope.FileArgumentIndex()
	return known
}

func observationNamespace(source pipeline.SourceProvenance, envelope *pipeline.PacketEnvelope, packet gopacket.Packet, context BatchContext) (string, string) {
	scope := source.ObservationScope
	if handle, known := scope.LiveHandleIndex(); known && context.TrustedOrigin && source.Kind == pipeline.SourceGRPC && envelope != nil {
		if envelope.FragmentOriginals != nil {
			return key("live-fragments", scope.NodeID(), scope.ProducerSessionID(), scope.CaptureEpoch()), key("live-fragments", scope.LocalKey())
		}
		if tcp := envelope.LiveTCPProvenance; tcp != nil && len(envelope.TCPOriginals) != 0 && len(envelope.TCPOriginals) == len(envelope.TCPOriginalOrdinals) &&
			tcp.CaptureEpoch != "" && tcp.CaptureEpoch == scope.CaptureEpoch() && tcp.HandleIndex == handle &&
			scope.NodeID() == source.NodeID && scope.ProducerSessionID() == source.ProducerSessionID {
			return key("live-tcp", scope.NodeID(), scope.ProducerSessionID(), scope.CaptureEpoch()), key("live-tcp", scope.LocalKey())
		}
	}
	native := source.Kind == pipeline.SourcePCAPReplay || source.Kind == pipeline.SourceLiveCapture
	file := !native && decodedFileObservation(source, envelope)
	var timeline, namespace string
	if file {
		if scope.CaptureEpoch() != "" {
			if context.TrustedOrigin && validFileOriginIdentifier(source.NodeID) && validFileOriginIdentifier(source.ProducerSessionID) {
				timeline = key("file", source.NodeID, source.ProducerSessionID, scope.CaptureEpoch())
			} else {
				timeline = key("file-untrusted-origin", context.LegacyOwner, source.NodeID, source.ProducerSessionID, scope.CaptureEpoch())
			}
		} else {
			// No transport epoch is substituted for an unavailable file epoch.
			timeline = key("file-unknown-capture", context.LegacyOwner, source.NodeID, source.ProducerSessionID)
		}
		namespace = key("file", scope.LocalKey())
	} else if native && scope.Available() && scope.CaptureEpoch() != "" {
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
	} else if file {
		if source.PacketProvenance.Derived {
			// Reconstructed bytes have representative file metadata, not a
			// complete physical frame or its original encapsulation stack.
			physical = nil
			prefix, known = observationscope.Scope{}, false
		} else {
			originalKnown = true
		}
	}
	version := "unknown"
	if physical != nil {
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
	}
	return timeline, key(namespace, "encapsulation", strconv.FormatBool(known), prefix.LocalKey(), version, strconv.FormatBool(originalKnown || native))
}

func validFileOriginIdentifier(value string) bool {
	return value != "" && len(value) <= observationscope.MaxIdentifierBytes && utf8.ValidString(value)
}
