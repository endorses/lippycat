package grpcadapter

import (
	"bytes"
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/sip"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/proto"
)

// ToPacketBatchWithLiveTCPOriginals encodes the negotiated live TCP profile.
// It copies original and logical bytes only after checking the whole batch.
func ToPacketBatchWithLiveTCPOriginals(batch *pipeline.PacketBatch) (*data.PacketBatch, error) {
	wire, err := toPacketBatch(batch, func(envelope *pipeline.PacketEnvelope) (*data.CapturedPacket, error) {
		if envelope == nil {
			return nil, fmt.Errorf("missing live packet envelope")
		}
		source := envelope.Source
		scope := source.ObservationScope
		if source.PacketProvenance != nil || source.OfflineRepresentation != 0 || source.Kind == pipeline.SourcePCAPReplay ||
			source.InputFile != "" || scope.InputFile() != "" || envelope.FragmentOriginals != nil {
			return nil, packetwire.ErrLiveTCPOriginalsUnsupported
		}
		group := envelope.LiveTCPProvenance
		if group == nil {
			if len(envelope.TCPOriginals) != 0 || len(envelope.TCPOriginalOrdinals) != 0 {
				return nil, packetwire.ErrLiveTCPOriginalsUnsupported
			}
			return CapturedPacketCarrier(envelope)
		}
		if source.Kind != pipeline.SourceLiveCapture || envelope.Original != nil || envelope.LinkType != layers.LinkTypeEthernet ||
			envelope.CaptureTime.IsZero() || envelope.CaptureLength != len(envelope.Data) || envelope.OriginalLength != envelope.CaptureLength ||
			scope.NodeID() == "" || scope.NodeID() != batch.Source.NodeID || source.NodeID != "" && source.NodeID != scope.NodeID() ||
			scope.CaptureEpoch() != group.CaptureEpoch || scope.InterfaceName() != source.InterfaceName {
			return nil, fmt.Errorf("live TCP SIP originals differ from their logical capture source")
		}
		if index, known := scope.InterfaceIndex(); known && index != source.InterfaceIndex {
			return nil, fmt.Errorf("live TCP SIP originals differ from their interface index")
		}
		if handle, known := scope.LiveHandleIndex(); known && handle != group.HandleIndex {
			return nil, fmt.Errorf("live TCP SIP originals differ from their capture handle")
		}
		packet, err := capturedPacketWithTimestamp(envelope, false, func(at time.Time, _ bool) (int64, error) {
			return packetwire.LiveFragmentTimestamp(at, true), nil
		})
		if err != nil {
			return nil, err
		}
		packet.LiveTcpOriginals, err = packetwire.BorrowLiveTCPOriginals(packet, envelope.TCPOriginals, envelope.TCPOriginalOrdinals, *group)
		return packet, err
	})
	if err != nil {
		return nil, err
	}
	if err := packetwire.ValidateBatchWithLiveTCPOriginals(wire, packetwire.OriginalPacketViewProfile); err != nil {
		return nil, err
	}
	for i, packet := range wire.Packets {
		if packet.LiveTcpOriginals != nil {
			if _, err := verifiedLiveTCPPacket(packet); err != nil {
				return nil, fmt.Errorf("encode live TCP SIP packet %d: %w", i, err)
			}
		}
	}
	for _, packet := range wire.Packets {
		packet.Data = bytes.Clone(packet.Data)
		for _, record := range packet.GetLiveTcpOriginals().GetRecords() {
			record.Data = bytes.Clone(record.Data)
		}
	}
	return wire, nil
}

// FromPacketBatchWithLiveTCPOriginals verifies physical reconstruction and
// selection attribution before attaching originals to a logical envelope.
// The caller supplies any authority derived from authenticated ingress.
func FromPacketBatchWithLiveTCPOriginals(batch *data.PacketBatch) (*pipeline.PacketBatch, error) {
	if err := packetwire.ValidateBatchWithLiveTCPOriginals(batch, packetwire.OriginalPacketViewProfile); err != nil {
		return nil, err
	}
	return fromPacketBatch(batch, func(packet *data.CapturedPacket, source pipeline.SourceProvenance) (*pipeline.PacketEnvelope, error) {
		group := packet.GetLiveTcpOriginals()
		if group == nil {
			return FromCapturedPacket(packet, source)
		}
		verified, err := verifiedLiveTCPPacket(packet)
		if err != nil {
			return nil, err
		}
		encapsulation, pathKnown := verified.path.Encapsulation()
		scope, err := observationscope.New(observationscope.Facts{
			NodeID: source.NodeID, ProducerSessionID: source.ProducerSessionID, CaptureEpoch: group.CaptureEpoch,
			InterfaceName: packet.InterfaceName, InterfaceIndex: packet.InterfaceIndex, InterfaceIndexKnown: packet.InterfaceIndex != 0,
			LiveHandleIndex: group.HandleIndex, LiveHandleIndexKnown: true,
			ObservationDomain: packet.ObservationDomain, ObservationDomainKnown: packet.ObservationDomainKnown,
			IPVersion: verified.path.IPVersion(), EncapsulationKnown: pathKnown, Layers: encapsulation,
		})
		if err != nil {
			return nil, fmt.Errorf("verified physical live TCP SIP scope: %w", err)
		}
		source.ObservationScope = scope
		envelope, err := fromCapturedPacketAtWithMetadata(packet, source, verified.captureTime, func(envelope *pipeline.PacketEnvelope, metadata *data.PacketMetadata) error {
			// A grouped SIP message can carry only the nested SIP annotation.
			// Use the checked tuple for flow analysis regardless of enrichment.
			canonical := proto.CloneOf(metadata)
			event := verified.event
			canonical.Protocol, canonical.Transport = "SIP", "TCP"
			canonical.SrcIp, canonical.DstIp = event.SourceIP, event.DestinationIP
			canonical.SrcPort, canonical.DstPort = uint32(event.SourcePort), uint32(event.DestinationPort)
			var err error
			envelope.Metadata, err = prepareMetadata(canonical)
			return err
		})
		if err != nil {
			return nil, err
		}
		envelope.LiveTCPProvenance = &packetview.LiveTCPProvenance{
			CaptureEpoch: group.CaptureEpoch, HandleIndex: group.HandleIndex, PolicyGeneration: group.PolicyGeneration,
			CompletionOrdinal: group.CompletionOrdinal,
		}
		if err := attachVerifiedTCPOriginals(envelope, verified.records, layers.LinkTypeEthernet); err != nil {
			return nil, err
		}
		return envelope, nil
	})
}

type verifiedLiveTCP struct {
	records     []packetview.TCPOriginalRecord
	captureTime time.Time
	path        observationscope.Scope
	event       sip.Event
}

func verifiedLiveTCPPacket(packet *data.CapturedPacket) (verifiedLiveTCP, error) {
	records, completion, err := packetwire.LiveTCPRecords(packet)
	if err != nil {
		return verifiedLiveTCP{}, err
	}
	event, path, err := capture.VerifyLiveTCPSIPOriginals(records, packet.Data, completion.Timestamp, packet.LiveTcpOriginals.CompletionOrdinal)
	if err != nil {
		return verifiedLiveTCP{}, fmt.Errorf("verify live TCP SIP originals: %w", err)
	}
	if err := validateReplaySIPAttribution(packet.Metadata, event); err != nil {
		return verifiedLiveTCP{}, err
	}
	return verifiedLiveTCP{records: records, captureTime: completion.Timestamp, path: path, event: event}, nil
}
