package packetwire

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const LiveFragmentOriginalsVersion uint32 = 1
const LiveFragmentOriginalsFieldNumber protowire.Number = 21

var ErrLiveFragmentOriginalsUnsupported = errors.New("physical live fragment originals require a negotiated live packet profile")

// ValidateBatchWithLiveFragmentOriginals checks the bounded wire representation.
// The receiving adapter must independently verify reconstruction before use.
func ValidateBatchWithLiveFragmentOriginals(batch *data.PacketBatch, view uint32) error {
	profile, err := NormalizePacketViewProfile(view)
	if err != nil {
		return err
	}
	if profile != OriginalPacketViewProfile {
		return ErrLiveFragmentOriginalsUnsupported
	}
	if proto.Size(batch) > constants.MaxGRPCMessageSize {
		return errors.New("live fragment batch exceeds the gRPC message limit")
	}
	if err := validateLiveFragmentBatchHeaders(batch, true); err != nil {
		return err
	}
	for i, packet := range batch.GetPackets() {
		if packet.LiveFragmentOriginals == nil {
			if err := validatePacketView(packet, profile); err != nil {
				return fmt.Errorf("packet %d: %w", i, err)
			}
			continue
		}
		if _, _, err := validateLiveFragmentRecords(packet, packet.LiveFragmentOriginals, nil); err != nil {
			return fmt.Errorf("packet %d: %w", i, err)
		}
	}
	return nil
}

// HasLiveFragmentOriginals selects the representation of a concrete batch.
// The caller must still check its negotiated transport or durable profile.
func HasLiveFragmentOriginals(batch *data.PacketBatch) bool {
	for _, packet := range batch.GetPackets() {
		if packet.GetLiveFragmentOriginals() != nil {
			return true
		}
	}
	return false
}

func validateLiveFragmentBatchHeaders(batch *data.PacketBatch, requireIdentity bool) error {
	if batch == nil {
		return nil
	}
	if err := rejectOfflineWire(batch.ProtoReflect().GetUnknown(), true); err != nil {
		return err
	}
	for i, packet := range batch.Packets {
		if packet == nil {
			return fmt.Errorf("packet %d: nil live packet", i)
		}
		if packet.LiveFragmentOriginals == nil {
			if err := RejectOfflineProvenancePacket(packet); err != nil {
				return fmt.Errorf("packet %d: %w", i, err)
			}
			continue
		}
		if (requireIdentity || batch.HunterId != "") && !validLiveFragmentIdentifier(batch.HunterId) {
			return errors.New("physical live fragments require a capture source identity")
		}
		if err := validateLiveFragmentHeader(packet, packet.LiveFragmentOriginals); err != nil {
			return fmt.Errorf("packet %d: %w", i, err)
		}
	}
	return nil
}

// LiveFragmentTimestamp is only a compatibility projection. The final physical
// member's exact optional time determines availability and capture time.
func LiveFragmentTimestamp(at time.Time, known bool) int64 {
	if !known {
		return 0
	}
	return exactLegacyTimestamp(at)
}

func validLiveFragmentIdentifier(value string) bool {
	return value != "" && len(value) <= observationscope.MaxIdentifierBytes && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func validateLiveFragmentHeader(packet *data.CapturedPacket, group *data.LiveFragmentOriginals) error {
	if group.Version != LiveFragmentOriginalsVersion || group.PolicyGeneration == 0 || !validLiveFragmentIdentifier(group.CaptureEpoch) || len(group.ProtoReflect().GetUnknown()) != 0 || len(group.Records) == 0 || len(group.Records) > constants.MaxIPFragmentRecords {
		return errors.New("invalid physical live fragment group fields")
	}
	if !validLiveFragmentIdentifier(packet.InterfaceName) || packet.OfflineProvenance != nil || packet.OfflineFragmentOriginals != nil || packet.PacketViewRecipe != nil || uint64(packet.CaptureLength) != uint64(len(packet.Data)) || packet.OriginalLength != packet.CaptureLength {
		return errors.New("physical live fragments require an independent reconstructed datagram")
	}
	if packet.OfflineTcpOriginals != nil {
		return ErrOfflineTCPOriginalsUnsupported
	}
	if packet.LiveTcpOriginals != nil {
		return ErrLiveTCPOriginalsUnsupported
	}
	if err := rejectOfflineWire(packet.ProtoReflect().GetUnknown(), false); err != nil {
		return err
	}
	if err := validateDirectFragmentSelection(packet); err != nil {
		return err
	}
	if packet.GetMetadata().GetRtp() != nil && packet.GetMetadata().GetSip() != nil {
		return errors.New("physical live fragments cannot carry inherited RTP call metadata")
	}
	_, err := LiveFragmentViewRecipe(group)
	return err
}

// LiveFragmentViewRecipe validates the optional recipe carried by live version
// 1. It never uses the recipe as a source of authority or skips reconstruction.
func LiveFragmentViewRecipe(group *data.LiveFragmentOriginals) (*packetview.Recipe, error) {
	if group.GetReassembledView() == nil {
		return nil, nil
	}
	return singleVXLANFragmentRecipe(group.ReassembledView)
}

func validateLiveFragmentRecords(packet *data.CapturedPacket, group *data.LiveFragmentOriginals, decode []packetview.FragmentRecord) (gopacket.CaptureInfo, bool, error) {
	var last gopacket.CaptureInfo
	var timestampKnown bool
	var ordinal uint64
	var payload int
	for i, record := range group.Records {
		ci, known, err := validateFragmentRecord(record)
		if err != nil {
			return last, false, err
		}
		if uint32(ci.InterfaceIndex) != packet.InterfaceIndex || i != 0 && record.PhysicalOrdinal <= ordinal || len(record.Data) > constants.MaxGRPCMessageSize-payload {
			return last, false, errors.New("invalid physical live fragment source, order or size")
		}
		payload += len(record.Data)
		last, timestampKnown, ordinal = ci, known, record.PhysicalOrdinal
		if decode != nil {
			decode[i] = packetview.FragmentRecord{Data: record.Data, Capture: ci, LinkType: layers.LinkType(group.OriginalLinkType), PhysicalOrdinal: ordinal, TimestampKnown: known}
		}
	}
	if packet.TimestampNs != LiveFragmentTimestamp(last.Timestamp, timestampKnown) {
		return last, false, errors.New("logical live packet time differs from the completing physical capture")
	}
	return last, timestampKnown, nil
}

// BorrowLiveFragmentOriginals borrows immutable member frames until the
// complete output batch passes its byte bound. The adapter then takes copies.
func BorrowLiveFragmentOriginals(packet *data.CapturedPacket, originals *packetview.FragmentOriginals, epoch string, recipe *packetview.Recipe) (*data.LiveFragmentOriginals, error) {
	handle, known := originals.LiveCaptureHandle()
	if !known || originals.Len() == 0 || originals.Len() > constants.MaxIPFragmentRecords || len(originals.Data()) > constants.MaxGRPCMessageSize {
		return nil, errors.New("invalid physical live fragment ownership or size")
	}
	_, link, _, _, _ := originals.Record(0)
	group := &data.LiveFragmentOriginals{Version: LiveFragmentOriginalsVersion, CaptureEpoch: epoch, HandleIndex: handle, PolicyGeneration: originals.PhysicalPolicyGeneration(), OriginalLinkType: uint32(link), Records: make([]*data.OfflineFragmentRecord, originals.Len())}
	if recipe != nil {
		value, err := RecipeToProto(*recipe)
		if err != nil {
			return nil, err
		}
		group.ReassembledView = value
	}
	for i := range group.Records {
		frame, _, ci, ordinal, known := originals.Record(i)
		facts, err := infoToProto(ci, known)
		if err != nil {
			return nil, err
		}
		group.Records[i] = &data.OfflineFragmentRecord{Data: frame, Capture: facts, PhysicalOrdinal: ordinal}
	}
	if err := validateLiveFragmentHeader(packet, group); err != nil {
		return nil, err
	}
	return group, nil
}

// DecodeLiveFragmentOriginals owns all records and returns the completing
// physical facts. The caller verifies the reconstructed view independently.
func DecodeLiveFragmentOriginals(packet *data.CapturedPacket) (*packetview.FragmentOriginals, gopacket.CaptureInfo, error) {
	var empty gopacket.CaptureInfo
	group := packet.GetLiveFragmentOriginals()
	if group == nil {
		return nil, empty, errors.New("physical live fragments are required")
	}
	if err := validateLiveFragmentHeader(packet, group); err != nil {
		return nil, empty, err
	}
	records := make([]packetview.FragmentRecord, len(group.Records))
	last, _, err := validateLiveFragmentRecords(packet, group, records)
	if err != nil {
		return nil, empty, err
	}
	originals, err := packetview.NewLiveFragmentOriginalsOnHandle(records, group.PolicyGeneration, group.HandleIndex)
	return originals, last, err
}
