package packetwire

import (
	"errors"
	"fmt"
	"slices"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const FragmentOriginalsVersion uint32 = 1
const OfflineFragmentOriginalsFieldNumber protowire.Number = 20
const FragmentViewRecipeVersion uint32 = 1

var ErrFragmentOriginalsUnsupported = errors.New("physical fragment originals require a compatible finite replay profile")
var ErrFragmentViewRecipeUnsupported = fmt.Errorf("reassembled fragment view recipe is unavailable: %w", ErrFragmentOriginalsUnsupported)

// ValidateReliableFragmentVersions checks the indivisible reliable replay
// capability. A prepared origin must be able to replay any supported recipe
// still on disk, so the stream either accepts both versions or accepts neither.
func ValidateReliableFragmentVersions(fragments, recipe uint32) error {
	if fragments == 0 && recipe == 0 {
		return nil
	}
	if fragments != FragmentOriginalsVersion || recipe != FragmentViewRecipeVersion {
		return ErrFragmentOriginalsUnsupported
	}
	return nil
}

// ValidateBatchWithOfflineFragmentOriginals validates exact file envelopes and
// the on-wire group framing. The receiver separately verifies reconstruction
// before admitting any packet or crossing an output boundary.
func ValidateBatchWithOfflineFragmentOriginals(batch *data.PacketBatch, view uint32) error {
	return ValidateBatchWithOfflineFragmentViews(batch, view, 0)
}

func ValidateBatchWithOfflineFragmentViews(batch *data.PacketBatch, view, recipeVersion uint32) error {
	return validateBatchWithOfflineFragmentViews(batch, view, recipeVersion, true)
}

// ValidateBatchWithDurableFragmentViews preserves previously retained derived
// records through a prepared reliable stream and validates any attached group.
func ValidateBatchWithDurableFragmentViews(batch *data.PacketBatch, view, recipeVersion uint32) error {
	return validateBatchWithOfflineFragmentViews(batch, view, recipeVersion, false)
}

func validateBatchWithOfflineFragmentViews(batch *data.PacketBatch, view, recipeVersion uint32, requireGroups bool) error {
	if recipeVersion > FragmentViewRecipeVersion {
		return ErrFragmentViewRecipeUnsupported
	}
	if proto.Size(batch) > constants.MaxGRPCMessageSize {
		return errors.New("finite fragment replay batch exceeds the gRPC message limit")
	}
	if err := validateBatchRepresentations(batch, view, OfflineProvenanceVersion, true); err != nil {
		return err
	}
	if err := validateOfflineFragmentHeaders(batch, recipeVersion, requireGroups); err != nil {
		return err
	}
	return validateFragmentRecordLengths(batch)
}

func validateOfflineFragmentHeaders(batch *data.PacketBatch, recipeVersion uint32, requireGroups bool) error {
	for i, packet := range batch.GetPackets() {
		if packet.GetOfflineFragmentOriginals() == nil {
			if requireGroups && packet.GetOfflineProvenance().GetRepresentation() == uint32(OfflineDerivedRepresentative) {
				return fmt.Errorf("packet %d: derived file datagram has no physical fragment originals", i)
			}
			continue
		}
		if err := validateOfflineFragmentHeader(packet); err != nil {
			return fmt.Errorf("packet %d: %w", i, err)
		}
		if _, err := OfflineFragmentViewRecipe(packet.OfflineFragmentOriginals, recipeVersion); err != nil {
			return fmt.Errorf("packet %d: %w", i, err)
		}
	}
	return nil
}

func validateFragmentRecordLengths(batch *data.PacketBatch) error {
	for i, packet := range batch.GetPackets() {
		for _, record := range packet.GetOfflineFragmentOriginals().GetRecords() {
			if _, _, err := validateFragmentRecord(record); err != nil {
				return fmt.Errorf("packet %d: %w", i, err)
			}
		}
	}
	return nil
}

func validateFragmentRecord(record *data.OfflineFragmentRecord) (gopacket.CaptureInfo, bool, error) {
	if record == nil || len(record.ProtoReflect().GetUnknown()) != 0 || len(record.Data) == 0 {
		return gopacket.CaptureInfo{}, false, errors.New("invalid physical fragment record")
	}
	ci, known, err := infoFromProto(record.Capture)
	if err != nil || len(record.Data) != ci.CaptureLength {
		return gopacket.CaptureInfo{}, false, errors.New("invalid physical fragment capture information")
	}
	return ci, known, nil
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
	return singleVXLANFragmentRecipe(group.ReassembledView)
}

func singleVXLANFragmentRecipe(wire *data.PacketViewRecipe) (*packetview.Recipe, error) {
	recipe, err := RecipeFromProto(wire)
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
	if packet.GetOfflineTcpOriginals() != nil {
		return ErrOfflineTCPOriginalsUnsupported
	}
	if packet == nil || packet.OfflineProvenance.GetRepresentation() != uint32(OfflineDerivedRepresentative) || !packet.OfflineProvenance.GetDerived() || packet.PacketViewRecipe != nil {
		return errors.New("physical fragment originals require a derived file datagram")
	}
	return validateDirectFragmentSelection(packet)
}

func validateDirectFragmentSelection(packet *data.CapturedPacket) error {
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
		ci, known, err := validateFragmentRecord(record)
		if err != nil {
			return OfflineProvenance{}, nil, err
		}
		if len(record.Data) > constants.MaxGRPCMessageSize-payload {
			return OfflineProvenance{}, nil, errors.New("oversized physical fragment records")
		}
		payload += len(record.Data)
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
