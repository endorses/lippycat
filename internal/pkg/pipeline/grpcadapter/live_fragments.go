package grpcadapter

import (
	"bytes"
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
)

// ToPacketBatchWithLiveFragmentOriginals projects one logical packet and its
// independently verified physical records without a file provenance sidecar.
func ToPacketBatchWithLiveFragmentOriginals(batch *pipeline.PacketBatch) (*data.PacketBatch, error) {
	wire, err := toPacketBatch(batch, func(envelope *pipeline.PacketEnvelope) (*data.CapturedPacket, error) {
		if envelope == nil {
			return nil, fmt.Errorf("missing live packet envelope")
		}
		if envelope.LiveTCPProvenance != nil {
			return nil, packetwire.ErrLiveTCPOriginalsUnsupported
		}
		if envelope.Source.PacketProvenance != nil || envelope.Source.OfflineRepresentation != 0 || envelope.Source.Kind == pipeline.SourcePCAPReplay || envelope.Source.InputFile != "" || envelope.Source.ObservationScope.InputFile() != "" {
			return nil, packetwire.ErrOfflineProvenanceUnsupported
		}
		originals := envelope.FragmentOriginals
		if originals == nil {
			return CapturedPacketCarrier(envelope)
		}
		scope := envelope.Source.ObservationScope
		if envelope.Original != nil || scope.NodeID() == "" || scope.NodeID() != batch.Source.NodeID || scope.InterfaceName() != envelope.Source.InterfaceName || envelope.Source.NodeID != "" && envelope.Source.NodeID != scope.NodeID() {
			return nil, fmt.Errorf("physical fragment observation differs from its live source")
		}
		if index, known := scope.InterfaceIndex(); known && index != envelope.Source.InterfaceIndex {
			return nil, fmt.Errorf("physical fragment observation differs from its live interface index")
		}
		if handle, known := scope.LiveHandleIndex(); known {
			if groupHandle, known := originals.LiveCaptureHandle(); !known || handle != groupHandle {
				return nil, fmt.Errorf("physical fragment observation differs from its capture handle")
			}
		}
		recipe, err := capture.DeriveLiveFragmentRecipe(originals, envelope.Data, envelope.LinkType)
		if err != nil {
			return nil, err
		}
		_, _, completing, _, timeKnown := originals.Record(originals.Len() - 1)
		if uint32(completing.InterfaceIndex) != envelope.Source.InterfaceIndex || timeKnown && !completing.Timestamp.Equal(envelope.CaptureTime) {
			return nil, fmt.Errorf("logical live packet differs from the completing physical capture")
		}
		packet, err := capturedPacketWithTimestamp(envelope, false, func(time.Time, bool) (int64, error) {
			return packetwire.LiveFragmentTimestamp(completing.Timestamp, timeKnown), nil
		})
		if err != nil {
			return nil, err
		}
		if packet.GetMetadata().GetRtp() != nil {
			packet.Metadata.Sip = nil
		}
		if err := validateFragmentCallID(packet); err != nil {
			return nil, err
		}
		packet.LiveFragmentOriginals, err = packetwire.BorrowLiveFragmentOriginals(packet, originals, scope.CaptureEpoch(), recipe)
		return packet, err
	})
	if err != nil {
		return nil, err
	}
	if err := packetwire.ValidateBatchWithLiveFragmentOriginals(wire, packetwire.OriginalPacketViewProfile); err != nil {
		return nil, err
	}
	for _, packet := range wire.Packets {
		packet.Data = bytes.Clone(packet.Data)
		for _, record := range packet.GetLiveFragmentOriginals().GetRecords() {
			record.Data = bytes.Clone(record.Data)
		}
	}
	return wire, nil
}

// FromPacketBatchWithLiveFragmentOriginals verifies a bounded live group and
// its logical bytes. The authenticated ingress supplies any source trust.
func FromPacketBatchWithLiveFragmentOriginals(batch *data.PacketBatch) (*pipeline.PacketBatch, error) {
	if err := packetwire.ValidateBatchWithLiveFragmentOriginals(batch, packetwire.OriginalPacketViewProfile); err != nil {
		return nil, err
	}
	return fromPacketBatch(batch, func(packet *data.CapturedPacket, origin pipeline.SourceProvenance) (*pipeline.PacketEnvelope, error) {
		group := packet.GetLiveFragmentOriginals()
		if group == nil {
			return FromCapturedPacket(packet, origin)
		}
		originals, completion, err := packetwire.DecodeLiveFragmentOriginals(packet)
		if err != nil {
			return nil, err
		}
		recipe, err := packetwire.LiveFragmentViewRecipe(group)
		if err != nil {
			return nil, err
		}
		path, udpFragments, err := capture.VerifyLiveFragmentObservation(originals, packet.Data, layers.LinkType(packet.LinkType), recipe)
		if err != nil {
			return nil, fmt.Errorf("verify physical live fragment originals: %w", err)
		}
		if err := validateFragmentCallID(packet); err != nil {
			return nil, err
		}
		encapsulation, pathKnown := path.Encapsulation()
		scope, err := observationscope.New(observationscope.Facts{NodeID: origin.NodeID, ProducerSessionID: origin.ProducerSessionID, CaptureEpoch: group.CaptureEpoch,
			InterfaceName: packet.InterfaceName, InterfaceIndex: packet.InterfaceIndex, InterfaceIndexKnown: packet.InterfaceIndex != 0,
			LiveHandleIndex: group.HandleIndex, LiveHandleIndexKnown: true,
			ObservationDomain: packet.ObservationDomain, ObservationDomainKnown: packet.ObservationDomainKnown,
			IPVersion: path.IPVersion(), EncapsulationKnown: pathKnown, Layers: encapsulation})
		if err != nil {
			return nil, fmt.Errorf("verified physical live fragment scope: %w", err)
		}
		origin.ObservationScope = scope
		envelope, err := fromCapturedPacketAt(packet, origin, completion.Timestamp)
		if err != nil {
			return nil, err
		}
		envelope.FragmentOriginals = originals
		envelope.ReceivedUDPFragments = udpFragments
		return envelope, nil
	})
}
