package grpcadapter

import (
	"bytes"
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/proto"
)

// ToPacketBatchWithOfflineFragmentOriginals encodes files at the explicitly
// selected finite best-effort boundary. Verify the relationship to the logical
// packet before any group is published.
func ToPacketBatchWithOfflineFragmentOriginals(batch *pipeline.PacketBatch) (*data.PacketBatch, error) {
	return ToPacketBatchWithOfflineFragmentViews(batch, 0)
}

func ToPacketBatchWithOfflineFragmentViews(batch *pipeline.PacketBatch, recipeVersion uint32) (*data.PacketBatch, error) {
	return toPacketBatchWithFragmentViews(batch, recipeVersion, true)
}

// ToPacketBatchWithDurableFragmentViews preserves an older derived record when
// projecting it alongside an independently verified group for a downstream
// capability check. New exact source capture still uses the stricter encoder.
func ToPacketBatchWithDurableFragmentViews(batch *pipeline.PacketBatch, recipeVersion uint32) (*data.PacketBatch, error) {
	return toPacketBatchWithFragmentViews(batch, recipeVersion, false)
}

func toPacketBatchWithFragmentViews(batch *pipeline.PacketBatch, recipeVersion uint32, requireGroups bool) (*data.PacketBatch, error) {
	if recipeVersion > packetwire.FragmentViewRecipeVersion {
		return nil, packetwire.ErrFragmentViewRecipeUnsupported
	}
	wire, err := toPacketBatch(batch, func(envelope *pipeline.PacketEnvelope) (*data.CapturedPacket, error) {
		packet, err := ToCapturedPacketWithOfflineProvenance(envelope)
		if err != nil {
			return nil, err
		}
		if envelope.FragmentOriginals == nil {
			if requireGroups && packet.GetOfflineProvenance().GetRepresentation() == uint32(packetwire.OfflineDerivedRepresentative) {
				return nil, fmt.Errorf("derived file datagram has no physical fragment originals")
			}
			return packet, nil
		}
		value, err := packetwire.ValidateOfflinePacketProvenance(packet)
		if err != nil {
			return nil, err
		}
		recipe, err := capture.DeriveFragmentRecipe(envelope.FragmentOriginals, packet.Data, &value.Packet)
		if err != nil {
			return nil, fmt.Errorf("encode physical fragment originals: %w", err)
		}
		if recipe != nil && recipeVersion != packetwire.FragmentViewRecipeVersion {
			return nil, packetwire.ErrFragmentViewRecipeUnsupported
		}
		if packet.GetMetadata().GetRtp() != nil {
			// RTP call annotations come from another packet. This profile
			// preserves the independent RTP observation and its own metadata.
			packet.Metadata.Sip = nil
		}
		if err := validateFragmentCallID(packet); err != nil {
			return nil, err
		}
		packet.OfflineFragmentOriginals, err = packetwire.BorrowOfflineFragmentOriginals(packet, envelope.FragmentOriginals, value, recipe)
		if err != nil {
			return nil, fmt.Errorf("encode physical fragment originals: %w", err)
		}
		return packet, nil
	})
	if err != nil {
		return nil, err
	}
	if proto.Size(wire) > constants.MaxGRPCMessageSize {
		return nil, fmt.Errorf("finite fragment replay batch exceeds the gRPC message limit")
	}
	for _, packet := range wire.GetPackets() {
		for _, record := range packet.GetOfflineFragmentOriginals().GetRecords() {
			record.Data = bytes.Clone(record.Data)
		}
	}
	return wire, nil
}

// FromPacketBatchWithOfflineFragmentOriginals admits one verified logical
// envelope and an immutable PCAP backing for each group. It supplies no source
// trust, policy authority or durable custody.
func FromPacketBatchWithOfflineFragmentOriginals(batch *data.PacketBatch) (*pipeline.PacketBatch, error) {
	return FromPacketBatchWithOfflineFragmentViews(batch, 0)
}

func FromPacketBatchWithOfflineFragmentViews(batch *data.PacketBatch, recipeVersion uint32) (*pipeline.PacketBatch, error) {
	if err := packetwire.ValidateBatchWithOfflineFragmentViews(batch, packetwire.OriginalPacketViewProfile, recipeVersion); err != nil {
		return nil, err
	}
	return fromPacketBatchWithFragmentViews(batch, recipeVersion)
}

// FromPacketBatchWithDurableFragmentViews verifies the physical groups while
// preserving previously retained records that used a legacy derived view.
func FromPacketBatchWithDurableFragmentViews(batch *data.PacketBatch, recipeVersion uint32) (*pipeline.PacketBatch, error) {
	if err := packetwire.ValidateBatchWithDurableFragmentViews(batch, packetwire.OriginalPacketViewProfile, recipeVersion); err != nil {
		return nil, err
	}
	return fromPacketBatchWithFragmentViews(batch, recipeVersion)
}

func fromPacketBatchWithFragmentViews(batch *data.PacketBatch, recipeVersion uint32) (*pipeline.PacketBatch, error) {
	return fromPacketBatch(batch, func(packet *data.CapturedPacket, source pipeline.SourceProvenance) (*pipeline.PacketEnvelope, error) {
		if packet.GetOfflineFragmentOriginals() == nil {
			return FromCapturedPacketWithOfflineProvenance(packet, source)
		}
		value, originals, err := packetwire.DecodeOfflineFragmentOriginals(packet)
		if err != nil {
			return nil, err
		}
		recipe, err := packetwire.OfflineFragmentViewRecipe(packet.OfflineFragmentOriginals, recipeVersion)
		if err != nil {
			return nil, err
		}
		path, udpFragments, err := capture.VerifyFiniteFragmentObservation(originals, packet.Data, &value.Packet, recipe)
		if err != nil {
			return nil, fmt.Errorf("verify physical fragment originals: %w", err)
		}
		if err := validateFragmentCallID(packet); err != nil {
			return nil, err
		}
		envelope, err := fromCapturedFilePacket(packet, source, value)
		if err != nil {
			return nil, err
		}
		envelope.FragmentOriginals = originals
		envelope.ReceivedUDPFragments = udpFragments
		if path.Available() {
			facts := envelope.Source.ObservationScope.Facts()
			facts.Layers, facts.EncapsulationKnown = path.Encapsulation()
			facts.IPVersion = path.IPVersion()
			scope, err := observationscope.New(facts)
			if err != nil {
				return nil, fmt.Errorf("verified physical fragment path: %w", err)
			}
			envelope.Source.ObservationScope = scope
		}
		return envelope, nil
	})
}

func validateFragmentCallID(packet *data.CapturedPacket) error {
	id := packet.GetMetadata().GetSip().GetCallId()
	if id == "" {
		return nil
	}
	view := packetview.DecodeOuter(packet.Data, layers.LinkType(packet.LinkType))
	transport := view.Packet.TransportLayer()
	if transport == nil {
		return fmt.Errorf("physical fragment call ID has no SIP payload")
	}
	payload := transport.LayerPayload()
	for bytes.HasPrefix(payload, []byte("\r\n")) {
		payload = payload[2:]
	}
	parsed, err := sip.Parse(payload, sip.ParseOptions{})
	if err != nil || parsed.CallID != id {
		return fmt.Errorf("physical fragment call ID differs from its SIP payload")
	}
	return nil
}
