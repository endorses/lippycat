package grpcadapter

import (
	"fmt"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
)

// ToCapturedPacketWithOfflineProvenance preserves exact physical file facts.
// Callers must independently negotiate transport support and prepare durable
// readers before publishing its result. The adapter supplies no authority.
func ToCapturedPacketWithOfflineProvenance(envelope *pipeline.PacketEnvelope) (*data.CapturedPacket, error) {
	if envelope != nil && envelope.LiveTCPProvenance != nil {
		return nil, packetwire.ErrLiveTCPOriginalsUnsupported
	}
	if envelope == nil || envelope.Source.PacketProvenance == nil {
		return nil, fmt.Errorf("encode offline provenance: native file provenance is required")
	}
	provenance := *envelope.Source.PacketProvenance
	if envelope.Source.InputFile != "" && (envelope.Source.InputFile != provenance.SourcePath || envelope.Source.ArgumentIndex != provenance.SourceIndex || envelope.Source.LogicalSequence != provenance.LogicalSequence) {
		return nil, fmt.Errorf("encode offline provenance: file identity differs from envelope")
	}
	if !provenance.EffectiveCapture.Timestamp.Equal(envelope.CaptureTime) || provenance.EffectiveCapture.CaptureLength != envelope.CaptureLength || provenance.EffectiveCapture.Length != envelope.OriginalLength || provenance.EffectiveLinkType != envelope.LinkType {
		return nil, fmt.Errorf("encode offline provenance: effective capture differs from envelope")
	}
	if envelope.Original != nil {
		physical := envelope.Original.CaptureInfo()
		claimed := provenance.OriginalCapture
		if !physical.Timestamp.Equal(claimed.Timestamp) || physical.CaptureLength != claimed.CaptureLength || physical.Length != claimed.Length || physical.InterfaceIndex != claimed.InterfaceIndex || envelope.Original.LinkType() != provenance.OriginalLinkType {
			return nil, fmt.Errorf("encode offline provenance: original capture differs from immutable owner")
		}
	}
	epoch := envelope.Source.ObservationScope.CaptureEpoch()
	if !envelope.Source.ObservationScope.Available() && envelope.Source.Kind == pipeline.SourcePCAPReplay {
		epoch = envelope.Source.CaptureEpoch
	}
	representation := packetwire.OfflineRepresentation(envelope.Source.OfflineRepresentation)
	switch representation {
	case 0:
		representation = packetwire.OfflineOriginal
		if envelope.Original == nil && provenance.Derived {
			representation = packetwire.OfflineDerivedRepresentative
		}
	case packetwire.OfflineOriginal:
	case packetwire.OfflineDerivedRepresentative:
		if envelope.Original != nil {
			return nil, fmt.Errorf("encode offline provenance: representative has an original byte owner")
		}
	default:
		return nil, fmt.Errorf("encode offline provenance: unknown representation %d", representation)
	}
	value := packetwire.OfflineProvenance{Packet: provenance, CaptureEpoch: epoch, ObservationTime: envelope.Source.ObservationTime, ObservationTimeKnown: envelope.Source.ObservationTimeKnown, Representation: representation}
	sidecar, err := packetwire.OfflineProvenanceToProto(value)
	if err != nil {
		return nil, fmt.Errorf("encode offline provenance: %w", err)
	}
	// Exact timestamps live in the checked sidecar. In particular, neither a
	// wide date nor the explicitly available Go zero enters legacy UnixNano.
	packet, err := capturedPacketWithTimestampProfile(envelope, true, func(at time.Time, _ bool) (int64, error) {
		return packetwire.OfflineLegacyTimestamp(at), nil
	}, true)
	if err != nil {
		return nil, err
	}
	if representation == packetwire.OfflineOriginal {
		// Missing physical time can coexist with a nonzero synthetic analysis
		// time even when native capture has no separate OriginalRecord object.
		// The legacy header still describes the physical record, not high-water.
		packet.TimestampNs = packetwire.OfflineLegacyTimestamp(provenance.OriginalCapture.Timestamp)
		packet.CaptureLength, packet.OriginalLength = uint32(provenance.OriginalCapture.CaptureLength), uint32(provenance.OriginalCapture.Length)
		packet.InterfaceIndex, packet.LinkType = uint32(provenance.OriginalCapture.InterfaceIndex), uint32(provenance.OriginalLinkType)
	}
	packet.OfflineProvenance = sidecar
	if _, err := packetwire.ValidateOfflinePacketProvenance(packet); err != nil {
		return nil, fmt.Errorf("encode offline packet: %w", err)
	}
	return packet, nil
}

// FromCapturedPacketWithOfflineProvenance accepts the exact sidecar only at an
// explicitly selected boundary. Source.Kind and transport identity remain the
// caller's facts; file provenance supplies no local capture or LI authority.
// Absent sidecars retain the ordinary legacy conversion and unknown-zero rules.
func FromCapturedPacketWithOfflineProvenance(packet *data.CapturedPacket, source pipeline.SourceProvenance) (*pipeline.PacketEnvelope, error) {
	if packet == nil || packet.OfflineProvenance == nil {
		return FromCapturedPacket(packet, source)
	}
	value, err := packetwire.ValidateOfflinePacketProvenance(packet)
	if err != nil {
		return nil, fmt.Errorf("decode offline packet: %w", err)
	}
	return fromCapturedFilePacket(packet, source, value)
}

func fromCapturedFilePacket(packet *data.CapturedPacket, source pipeline.SourceProvenance, value packetwire.OfflineProvenance) (*pipeline.PacketEnvelope, error) {
	return fromCapturedFilePacketWithMetadata(packet, source, value, nil)
}

func fromCapturedFilePacketWithMetadata(packet *data.CapturedPacket, source pipeline.SourceProvenance, value packetwire.OfflineProvenance, set func(*pipeline.PacketEnvelope, *data.PacketMetadata) error) (*pipeline.PacketEnvelope, error) {
	provenance := value.Packet
	at := provenance.EffectiveCapture.Timestamp
	if value.Representation == packetwire.OfflineOriginal {
		at = provenance.OriginalCapture.Timestamp
	}
	envelope, err := fromCapturedPacketAtWithMetadata(packet, source, at, set)
	if err != nil {
		return nil, err
	}
	scope, err := offlineFileScope(envelope.Source, envelope.Source.InterfaceName, provenance, value.CaptureEpoch)
	if err != nil {
		return nil, fmt.Errorf("decode offline scope: %w", err)
	}
	if packet.PacketViewRecipe != nil {
		recipe, err := packetwire.RecipeFromProto(packet.PacketViewRecipe)
		if err != nil {
			return nil, err
		}
		provenance.ViewRecipe = &recipe
	}
	// Local backing locators are never imported as remotely resolvable storage.
	provenance.Locator, provenance.OriginalLocator = offline.Locator{}, offline.Locator{}
	envelope.Source.OfflineRepresentation = uint32(value.Representation)
	envelope.Source.PacketProvenance = &provenance
	envelope.Source.InputFile, envelope.Source.ArgumentIndex, envelope.Source.LogicalSequence = provenance.SourcePath, provenance.SourceIndex, provenance.LogicalSequence
	envelope.Source.ObservationScope = scope
	envelope.Source.ObservationTime, envelope.Source.ObservationTimeKnown = value.ObservationTime, value.ObservationTimeKnown
	envelope.CaptureTime = provenance.EffectiveCapture.Timestamp
	envelope.CaptureLength, envelope.OriginalLength, envelope.LinkType = provenance.EffectiveCapture.CaptureLength, provenance.EffectiveCapture.Length, provenance.EffectiveLinkType
	envelope.Packet().Metadata().CaptureInfo = provenance.EffectiveCapture
	return envelope, nil
}

// ToPacketBatchWithOfflineProvenance encodes supplied file facts exactly and
// retains legacy encoding for other envelopes. Selection is explicit; source kind
// and trust never imply support. Batch creation retains transport-time bounds.
func ToPacketBatchWithOfflineProvenance(batch *pipeline.PacketBatch) (*data.PacketBatch, error) {
	return toPacketBatch(batch, func(envelope *pipeline.PacketEnvelope) (*data.CapturedPacket, error) {
		if envelope != nil && envelope.Source.PacketProvenance != nil {
			return ToCapturedPacketWithOfflineProvenance(envelope)
		}
		if envelope != nil && envelope.Source.OfflineRepresentation != 0 {
			return nil, fmt.Errorf("encode offline provenance: representation without file provenance")
		}
		return ToCapturedPacket(envelope)
	})
}

func FromPacketBatchWithOfflineProvenance(batch *data.PacketBatch) (*pipeline.PacketBatch, error) {
	if err := packetwire.ValidateOfflineProvenanceBatchHeaders(batch, packetwire.OfflineProvenanceVersion); err != nil {
		return nil, err
	}
	return fromPacketBatch(batch, FromCapturedPacketWithOfflineProvenance)
}

func offlineFileScope(source pipeline.SourceProvenance, interfaceName string, packet offline.PacketProvenance, epoch string) (observationscope.Scope, error) {
	facts := observationscope.Facts{NodeID: source.NodeID, ProducerSessionID: source.ProducerSessionID, CaptureEpoch: epoch, InterfaceName: interfaceName, InputFile: packet.SourcePath, FileArgumentIndex: packet.SourceIndex, FileArgumentIndexKnown: true, ObservationDomain: source.ObservationDomain, ObservationDomainKnown: source.ObservationDomainKnown}
	if packet.Context.Format == offline.CaptureFormatPCAPNG {
		facts.FileSectionID, facts.FileSectionIDKnown = packet.Context.SectionID, true
		facts.FileInterfaceID, facts.FileInterfaceIDKnown = packet.Context.InterfaceID, true
	}
	return observationscope.New(facts)
}
