package packetwire

import (
	"errors"
	"fmt"
	"slices"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const FragmentOriginalsVersion uint32 = 1
const OfflineFragmentOriginalsFieldNumber protowire.Number = 20
const FragmentViewRecipeVersion uint32 = 1

var ErrFragmentOriginalsUnsupported = errors.New("physical fragment originals require negotiated finite best-effort replay")
var ErrFragmentViewRecipeUnsupported = fmt.Errorf("reassembled fragment view recipe is unavailable: %w", ErrFragmentOriginalsUnsupported)

// ValidateBatchWithOfflineFragmentOriginals validates exact file envelopes and
// the on-wire group framing. The receiver separately verifies reconstruction
// before admitting any packet or crossing an output boundary.
func ValidateBatchWithOfflineFragmentOriginals(batch *data.PacketBatch, view uint32) error {
	return ValidateBatchWithOfflineFragmentViews(batch, view, 0)
}

func ValidateBatchWithOfflineFragmentViews(batch *data.PacketBatch, view, recipeVersion uint32) error {
	if recipeVersion > FragmentViewRecipeVersion {
		return ErrFragmentViewRecipeUnsupported
	}
	if proto.Size(batch) > constants.MaxGRPCMessageSize {
		return errors.New("finite fragment replay batch exceeds the gRPC message limit")
	}
	if err := validateBatchRepresentations(batch, view, OfflineProvenanceVersion, true); err != nil {
		return err
	}
	for i, packet := range batch.GetPackets() {
		if packet.GetOfflineFragmentOriginals() == nil && packet.GetOfflineProvenance().GetRepresentation() == uint32(OfflineDerivedRepresentative) {
			return fmt.Errorf("packet %d: derived file datagram has no physical fragment originals", i)
		}
		if packet.GetOfflineFragmentOriginals() != nil {
			if err := validateOfflineFragmentHeader(packet); err != nil {
				return fmt.Errorf("packet %d: %w", i, err)
			}
			if _, err := OfflineFragmentViewRecipe(packet.OfflineFragmentOriginals, recipeVersion); err != nil {
				return fmt.Errorf("packet %d: %w", i, err)
			}
			for _, record := range packet.OfflineFragmentOriginals.Records {
				if record == nil || len(record.ProtoReflect().GetUnknown()) != 0 || len(record.Data) == 0 || uint64(len(record.Data)) != uint64(record.GetCapture().GetCaptureLength()) {
					return fmt.Errorf("packet %d: invalid physical fragment record", i)
				}
			}
		}
	}
	return nil
}

// OfflineFragmentViewRecipe validates the shape and permission for a recipe
// attached to the whole reassembly. The caller still verifies the actual view
// and its relationship to the physical group.
func OfflineFragmentViewRecipe(group *data.OfflineFragmentOriginals, recipeVersion uint32) (*packetview.Recipe, error) {
	if group.GetReassembledView() == nil {
		return nil, nil
	}
	if recipeVersion != FragmentViewRecipeVersion {
		return nil, ErrFragmentViewRecipeUnsupported
	}
	recipe, err := RecipeFromProto(group.ReassembledView)
	if err != nil {
		return nil, err
	}
	if len(recipe.Steps) != 1 || recipe.Steps[0].Kind != packetview.VXLAN {
		return nil, errors.New("reassembled fragment view requires one VXLAN extraction")
	}
	return &recipe, nil
}

func validateOfflineFragmentHeader(packet *data.CapturedPacket) error {
	group := packet.OfflineFragmentOriginals
	if group.Version != FragmentOriginalsVersion || len(group.ProtoReflect().GetUnknown()) != 0 || len(group.Records) == 0 || len(group.Records) > constants.MaxIPFragmentRecords {
		return errors.New("invalid physical fragment originals version or record count")
	}
	return validateOfflineFragmentSelection(packet)
}

func validateOfflineFragmentSelection(packet *data.CapturedPacket) error {
	if packet == nil || packet.OfflineProvenance.GetRepresentation() != uint32(OfflineDerivedRepresentative) || !packet.OfflineProvenance.GetDerived() || packet.PacketViewRecipe != nil {
		return errors.New("physical fragment originals require a derived file datagram")
	}
	if len(packet.InheritedMatchedFilterIds) != 0 || len(packet.CaptureSelectionProof) != 0 || packet.LearnedCaptureEvidence != nil || !slices.Equal(packet.MatchedFilterIds, packet.DirectMatchedFilterIds) {
		return errors.New("physical fragment originals do not support inherited selection")
	}
	return nil
}

// BorrowOfflineFragmentOriginals builds a sidecar after the caller has proved
// reassembly. It borrows immutable frames so the encoder can check the entire
// message size before copying any physical payload.
func BorrowOfflineFragmentOriginals(packet *data.CapturedPacket, group *packetview.FragmentOriginals, value OfflineProvenance, recipe *packetview.Recipe) (*data.OfflineFragmentOriginals, error) {
	if err := validateOfflineFragmentSelection(packet); err != nil {
		return nil, err
	}
	if group.Len() == 0 || group.Len() > constants.MaxIPFragmentRecords || len(group.Data()) > constants.MaxGRPCMessageSize {
		return nil, errors.New("invalid physical fragment originals size")
	}
	out := &data.OfflineFragmentOriginals{Version: FragmentOriginalsVersion, Records: make([]*data.OfflineFragmentRecord, group.Len())}
	if recipe != nil {
		encoded, err := RecipeToProto(*recipe)
		if err != nil {
			return nil, err
		}
		out.ReassembledView = encoded
	}
	for i := range out.Records {
		frame, _, ci, ordinal, known := group.Record(i)
		if known && value.ObservationTimeKnown && ci.Timestamp.After(value.ObservationTime) {
			return nil, errors.New("physical fragment time exceeds the capture high-water")
		}
		facts, err := infoToProto(ci, known)
		if err != nil {
			return nil, err
		}
		out.Records[i] = &data.OfflineFragmentRecord{Data: frame, Capture: facts, PhysicalOrdinal: ordinal}
	}
	return out, nil
}

// DecodeOfflineFragmentOriginals checks framing and owns the complete group.
// The replay adapter must also verify reconstruction from its members.
func DecodeOfflineFragmentOriginals(packet *data.CapturedPacket) (OfflineProvenance, *packetview.FragmentOriginals, error) {
	if packet.GetOfflineFragmentOriginals() == nil {
		return OfflineProvenance{}, nil, errors.New("physical fragment originals are required")
	}
	if err := validateOfflineFragmentHeader(packet); err != nil {
		return OfflineProvenance{}, nil, err
	}
	value, err := validateFilePacketProvenance(packet)
	if err != nil {
		return OfflineProvenance{}, nil, err
	}
	records := make([]packetview.FragmentRecord, len(packet.OfflineFragmentOriginals.Records))
	payload := 0
	for i, record := range packet.OfflineFragmentOriginals.Records {
		if record == nil || len(record.ProtoReflect().GetUnknown()) != 0 || len(record.Data) == 0 || len(record.Data) > constants.MaxGRPCMessageSize-payload {
			return OfflineProvenance{}, nil, errors.New("invalid or oversized physical fragment record")
		}
		payload += len(record.Data)
		ci, known, err := infoFromProto(record.Capture)
		if err != nil {
			return OfflineProvenance{}, nil, err
		}
		if known && value.ObservationTimeKnown && ci.Timestamp.After(value.ObservationTime) {
			return OfflineProvenance{}, nil, errors.New("physical fragment time exceeds the capture high-water")
		}
		records[i] = packetview.FragmentRecord{Data: record.Data, Capture: ci, LinkType: value.Packet.OriginalLinkType, PhysicalOrdinal: record.PhysicalOrdinal, TimestampKnown: known}
	}
	group, err := packetview.NewFragmentOriginals(records)
	if err != nil {
		return OfflineProvenance{}, nil, err
	}
	return value, group, nil
}
