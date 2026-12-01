package packetwire

import (
	"errors"
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const OfflineTCPOriginalsVersion uint32 = 1
const OfflineTCPFragmentOriginalsVersion uint32 = 2
const OfflineTCPOriginalsFieldNumber protowire.Number = 22

// Use the existing maximum number of physical contributors for a packet group.
const MaxOfflineTCPOriginalRecords = constants.MaxIPFragmentRecords

var ErrOfflineTCPOriginalsUnsupported = errors.New("physical TCP SIP originals require a compatible finite replay profile")

func durableTCPGroupWireVersion(raw []byte, descriptor protoreflect.MessageDescriptor, recordsField protowire.Number, maxVersion uint32, versionError error) (uint32, error) {
	if err := signedwire.Validate(raw, descriptor); err != nil {
		return 0, err
	}
	// Signed wire validation already checked lengths, field types and uniqueness.
	// Check the selected version and membership before decoding a batch.
	var version uint64
	var hasFragmentMembership bool
	for len(raw) != 0 {
		number, kind, n := protowire.ConsumeTag(raw)
		if n < 0 {
			return 0, versionError
		}
		raw = raw[n:]
		switch number {
		case 1:
			version, n = protowire.ConsumeVarint(raw)
		case recordsField:
			var record []byte
			record, n = protowire.ConsumeBytes(raw)
			for len(record) != 0 {
				field, _, size := protowire.ConsumeField(record)
				if size < 0 {
					return 0, versionError
				}
				hasFragmentMembership = hasFragmentMembership || field == 4
				record = record[size:]
			}
		default:
			n = protowire.ConsumeFieldValue(number, kind, raw)
		}
		if n < 0 {
			return 0, versionError
		}
		raw = raw[n:]
	}
	if version == 0 || version > uint64(maxVersion) || version == 1 && hasFragmentMembership {
		return 0, versionError
	}
	return uint32(version), nil
}

func HasOfflineTCPOriginals(batch *data.PacketBatch) bool {
	for _, packet := range batch.GetPackets() {
		if packet.GetOfflineTcpOriginals() != nil {
			return true
		}
	}
	return false
}

// OfflineTCPOriginalsBatchVersion returns the common finite TCP group version,
// or zero for a batch without groups. It does not validate packet contents.
func OfflineTCPOriginalsBatchVersion(batch *data.PacketBatch) (uint32, error) {
	var version uint32
	for _, packet := range batch.GetPackets() {
		group := packet.GetOfflineTcpOriginals()
		if group == nil {
			continue
		}
		if !SupportsBestEffortOfflineTCPOriginalsVersion(group.Version) || version != 0 && group.Version != version {
			return 0, ErrOfflineTCPOriginalsUnsupported
		}
		version = group.Version
	}
	return version, nil
}

// ValidateBatchWithOfflineTCPOriginals checks the bounded wire representation.
// The receiving adapter separately proves that the physical bytes are exactly
// those of the one selected SIP message.
func ValidateBatchWithOfflineTCPOriginals(batch *data.PacketBatch, view uint32) error {
	return ValidateBatchWithOfflineTCPOriginalsForVersion(batch, view, OfflineTCPOriginalsVersion)
}

// ValidateBatchWithOfflineTCPOriginalsForVersion checks exactly the selected
// finite replay profile. The direct v2 profile may represent IP fragments.
func ValidateBatchWithOfflineTCPOriginalsForVersion(batch *data.PacketBatch, view, version uint32) error {
	if view != OriginalPacketViewProfile || !SupportsBestEffortOfflineTCPOriginalsVersion(version) {
		return ErrOfflineTCPOriginalsUnsupported
	}
	if proto.Size(batch) > constants.MaxGRPCMessageSize {
		return errors.New("finite TCP SIP replay batch exceeds the gRPC message limit")
	}
	if batch == nil {
		return nil
	}
	if err := rejectOfflineProfileShadow(batch.ProtoReflect().GetUnknown(), 4); err != nil {
		return err
	}
	for i, packet := range batch.Packets {
		if _, err := validateOfflineTCPPacket(packet, version); err != nil {
			return fmt.Errorf("packet %d: %w", i, err)
		}
	}
	return nil
}

func validateOfflineTCPPacket(packet *data.CapturedPacket, version uint32) (OfflineProvenance, error) {
	if !SupportsBestEffortOfflineTCPOriginalsVersion(version) {
		return OfflineProvenance{}, ErrOfflineTCPOriginalsUnsupported
	}
	if packet.GetOfflineFragmentOriginals() != nil {
		return OfflineProvenance{}, ErrFragmentOriginalsUnsupported
	}
	value, err := validateFilePacketProvenance(packet)
	if err != nil {
		return OfflineProvenance{}, err
	}
	group := packet.OfflineTcpOriginals
	if group == nil {
		return value, nil
	}
	return value, validateOfflineTCPGroup(packet, value, version)
}

func validateOfflineTCPGroup(packet *data.CapturedPacket, value OfflineProvenance, version uint32) error {
	if err := validateTCPOriginalSelection(packet, value); err != nil {
		return err
	}
	return visitOfflineTCPRecords(packet.OfflineTcpOriginals, value, version, nil)
}

func validateTCPOriginalSelection(packet *data.CapturedPacket, value OfflineProvenance) error {
	p := value.Packet
	if value.Representation != OfflineDerivedRepresentative || !p.Derived || p.Context.TimestampMissing || value.CaptureEpoch == "" ||
		p.OriginalLinkType != layers.LinkTypeEthernet || p.EffectiveLinkType != layers.LinkTypeEthernet ||
		p.EffectiveCapture.Length != p.EffectiveCapture.CaptureLength || packet.GetMetadata().GetSip().GetCallId() == "" {
		return errors.New("physical TCP SIP originals require a complete derived Ethernet file packet")
	}
	if err := validateDirectFragmentSelection(packet); err != nil {
		return fmt.Errorf("invalid TCP SIP original selection: %w", err)
	}
	return nil
}

// OfflineTCPPacket borrows the exact file representation and physical records
// from a packet admitted by ValidateBatchWithOfflineTCPOriginals.
func OfflineTCPPacket(packet *data.CapturedPacket) (OfflineProvenance, []packetview.TCPOriginalRecord, error) {
	return OfflineTCPPacketForVersion(packet, OfflineTCPOriginalsVersion)
}

// OfflineTCPPacketForVersion borrows records for an exact finite profile.
func OfflineTCPPacketForVersion(packet *data.CapturedPacket, version uint32) (OfflineProvenance, []packetview.TCPOriginalRecord, error) {
	value, err := validateOfflineTCPPacket(packet, version)
	if err != nil || packet.OfflineTcpOriginals == nil {
		return value, nil, err
	}
	records := make([]packetview.TCPOriginalRecord, 0, len(packet.OfflineTcpOriginals.Records))
	err = visitOfflineTCPRecords(packet.OfflineTcpOriginals, value, version, func(record packetview.TCPOriginalRecord) {
		records = append(records, record)
	})
	return value, records, err
}

func visitOfflineTCPRecords(group *data.OfflineTCPOriginals, value OfflineProvenance, version uint32, visit func(packetview.TCPOriginalRecord)) error {
	if group.Version != version || len(group.ProtoReflect().GetUnknown()) != 0 ||
		len(group.Records) == 0 || len(group.Records) > MaxOfflineTCPOriginalRecords {
		return errors.New("invalid physical TCP SIP originals version or record count")
	}
	var ordinal uint64
	var payload int
	for i, record := range group.Records {
		if record == nil || len(record.ProtoReflect().GetUnknown()) != 0 || len(record.Data) == 0 ||
			len(record.Data) > constants.MaxGRPCMessageSize-payload || i > 0 && record.PhysicalOrdinal <= ordinal {
			return errors.New("invalid physical TCP SIP record ordering or bytes")
		}
		var completion packetview.TCPFragmentCompletion
		if record.FragmentCompletionOrdinal != nil {
			if version != OfflineTCPFragmentOriginalsVersion || *record.FragmentCompletionOrdinal < record.PhysicalOrdinal {
				return errors.New("invalid TCP SIP fragment membership for the finite replay profile")
			}
			completion = packetview.TCPFragmentCompletion{Ordinal: *record.FragmentCompletionOrdinal, Known: true}
		}
		ci, known, err := infoFromProto(record.Capture)
		if err != nil || !known || ci.Timestamp.IsZero() || len(record.Data) != ci.CaptureLength || ci.CaptureLength != ci.Length ||
			ci.InterfaceIndex != value.Packet.OriginalCapture.InterfaceIndex ||
			value.ObservationTimeKnown && ci.Timestamp.After(value.ObservationTime) {
			return errors.New("invalid physical TCP SIP record capture information")
		}
		if visit != nil {
			visit(packetview.TCPOriginalRecord{Data: record.Data, Capture: ci, PhysicalOrdinal: record.PhysicalOrdinal, FragmentCompletion: completion})
		}
		ordinal, payload = record.PhysicalOrdinal, payload+len(record.Data)
	}
	return nil
}

// BorrowOfflineTCPOriginals adds no capture or selection authority. It only
// builds a wire view of immutable native records for eventual size admission.
func BorrowOfflineTCPOriginals(packet *data.CapturedPacket, originals []*packetview.OriginalRecord, ordinals []uint64) (*data.OfflineTCPOriginals, error) {
	return BorrowOfflineTCPOriginalsForVersion(packet, originals, ordinals, nil, OfflineTCPOriginalsVersion)
}

// BorrowOfflineTCPOriginalsForVersion builds the immutable direct finite wire
// view, including optional fragment membership parallel to the native records.
func BorrowOfflineTCPOriginalsForVersion(packet *data.CapturedPacket, originals []*packetview.OriginalRecord, ordinals []uint64, completions []packetview.TCPFragmentCompletion, version uint32) (*data.OfflineTCPOriginals, error) {
	if !SupportsBestEffortOfflineTCPOriginalsVersion(version) || len(completions) != 0 && version != OfflineTCPFragmentOriginalsVersion {
		return nil, ErrOfflineTCPOriginalsUnsupported
	}
	if len(originals) == 0 || len(originals) > MaxOfflineTCPOriginalRecords || len(originals) != len(ordinals) {
		return nil, errors.New("invalid physical TCP SIP originals count")
	}
	if len(completions) != 0 && len(completions) != len(originals) {
		return nil, errors.New("TCP SIP fragment membership has a different record count")
	}
	value, err := ValidateOfflinePacketProvenance(packet)
	if err != nil {
		return nil, err
	}
	if err := validateTCPOriginalSelection(packet, value); err != nil {
		return nil, err
	}
	out := &data.OfflineTCPOriginals{Version: version, Records: make([]*data.OfflineTCPRecord, 0, len(originals))}
	for i, record := range originals {
		if record == nil || record.LinkType() != value.Packet.OriginalLinkType {
			return nil, errors.New("physical TCP SIP record has a different link type")
		}
		recipe := record.Recipe()
		if recipe.Version != packetview.Version || len(recipe.Steps) != 0 {
			return nil, errors.New("physical TCP SIP record has a transformed view")
		}
		ci, err := infoToProto(record.CaptureInfo(), true)
		if err != nil {
			return nil, err
		}
		wireRecord := &data.OfflineTCPRecord{Data: record.Data(), Capture: ci, PhysicalOrdinal: ordinals[i]}
		if len(completions) != 0 && completions[i].Known {
			wireRecord.FragmentCompletionOrdinal = proto.Uint64(completions[i].Ordinal)
		}
		out.Records = append(out.Records, wireRecord)
	}
	return out, visitOfflineTCPRecords(out, value, version, nil)
}
