package packetwire

import (
	"errors"
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const LiveTCPOriginalsVersion uint32 = 1
const LiveTCPFragmentOriginalsVersion uint32 = 2
const LiveTCPOriginalsFieldNumber protowire.Number = 23
const MaxLiveTCPOriginalRecords = constants.MaxIPFragmentRecords

var ErrLiveTCPOriginalsUnsupported = errors.New("physical live TCP SIP originals require a compatible live packet profile")

// SupportsBestEffortLiveTCPOriginalsVersion reports which exact TCP sidecar
// versions a best-effort receiver can select.
func SupportsBestEffortLiveTCPOriginalsVersion(version uint32) bool {
	return version == LiveTCPOriginalsVersion || version == LiveTCPFragmentOriginalsVersion
}

// HasLiveTCPOriginals identifies batches carrying physical live TCP evidence.
// A matching authenticated transport profile must still be negotiated.
func HasLiveTCPOriginals(batch *data.PacketBatch) bool {
	for _, packet := range batch.GetPackets() {
		if packet.GetLiveTcpOriginals() != nil {
			return true
		}
	}
	return false
}

// LiveTCPOriginalsBatchVersion returns the common live TCP group version,
// or zero for a batch without groups. It does not validate packet contents.
func LiveTCPOriginalsBatchVersion(batch *data.PacketBatch) (uint32, error) {
	var version uint32
	for _, packet := range batch.GetPackets() {
		group := packet.GetLiveTcpOriginals()
		if group == nil {
			continue
		}
		if !SupportsBestEffortLiveTCPOriginalsVersion(group.Version) || version != 0 && version != group.Version {
			return 0, ErrLiveTCPOriginalsUnsupported
		}
		version = group.Version
	}
	return version, nil
}

// ValidateBatchWithLiveTCPOriginals checks bounds and capture facts. The
// receiving adapter independently verifies the selected SIP message.
func ValidateBatchWithLiveTCPOriginals(batch *data.PacketBatch, view uint32) error {
	return ValidateBatchWithLiveTCPOriginalsForVersion(batch, view, LiveTCPOriginalsVersion)
}

// ValidateBatchWithLiveTCPOriginalsForVersion checks exactly the selected live
// profile. The direct v2 profile may represent IP fragments.
func ValidateBatchWithLiveTCPOriginalsForVersion(batch *data.PacketBatch, view, version uint32) error {
	if view != OriginalPacketViewProfile || !SupportsBestEffortLiveTCPOriginalsVersion(version) {
		return ErrLiveTCPOriginalsUnsupported
	}
	return validateLiveTCPBatch(batch, true, version)
}

func validateLiveTCPBatch(batch *data.PacketBatch, requireIdentity bool, version uint32) error {
	if proto.Size(batch) > constants.MaxGRPCMessageSize {
		return errors.New("live TCP SIP batch exceeds the gRPC message limit")
	}
	if batch == nil {
		return nil
	}
	if err := rejectOfflineWire(batch.ProtoReflect().GetUnknown(), true); err != nil {
		return err
	}
	for i, packet := range batch.Packets {
		if err := validateLiveTCPPacket(batch, packet, requireIdentity, version); err != nil {
			return fmt.Errorf("packet %d: %w", i, err)
		}
	}
	return nil
}

func validateLiveTCPPacket(batch *data.PacketBatch, packet *data.CapturedPacket, requireIdentity bool, version uint32) error {
	if packet == nil {
		return errors.New("nil live packet")
	}
	group := packet.LiveTcpOriginals
	if group == nil {
		if err := RejectOfflineProvenancePacket(packet); err != nil {
			return err
		}
		return validatePacketView(packet, OriginalPacketViewProfile)
	}
	if (requireIdentity || batch.HunterId != "") && !validLiveFragmentIdentifier(batch.HunterId) || len(batch.LearnedEvidenceVersions) != 0 ||
		batch.MonitorEventAnalysis != data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_UNSPECIFIED {
		return ErrLiveTCPOriginalsUnsupported
	}
	_, err := visitLiveTCPRecords(packet, group, version, nil)
	return err
}

func validateLiveTCPHeader(packet *data.CapturedPacket, group *data.LiveTCPOriginals, version uint32) error {
	if packet == nil || group == nil || group.Version != version || group.PolicyGeneration == 0 || !validLiveFragmentIdentifier(group.CaptureEpoch) ||
		len(group.ProtoReflect().GetUnknown()) != 0 || len(group.Records) == 0 || len(group.Records) > MaxLiveTCPOriginalRecords {
		return errors.New("invalid live TCP SIP original group fields")
	}
	if packet.OfflineProvenance != nil || packet.OfflineFragmentOriginals != nil || packet.OfflineTcpOriginals != nil || packet.LiveFragmentOriginals != nil {
		return ErrLiveTCPOriginalsUnsupported
	}
	if err := rejectOfflineWire(packet.ProtoReflect().GetUnknown(), false); err != nil {
		return err
	}
	const ethernet = uint32(layers.LinkTypeEthernet)
	if !validLiveFragmentIdentifier(packet.InterfaceName) || packet.PacketViewRecipe != nil || packet.LinkType != ethernet ||
		group.OriginalLinkType != ethernet || len(packet.Data) == 0 || uint64(packet.CaptureLength) != uint64(len(packet.Data)) ||
		packet.OriginalLength != packet.CaptureLength || packet.GetMetadata().GetSip().GetCallId() == "" || packet.GetRadius() != nil || packet.GetTlsKeys() != nil {
		return errors.New("physical live TCP SIP originals require a complete logical Ethernet SIP packet")
	}
	if err := validateDirectFragmentSelection(packet); err != nil {
		return fmt.Errorf("invalid live TCP SIP original selection: %w", err)
	}
	return nil
}

func visitLiveTCPRecords(packet *data.CapturedPacket, group *data.LiveTCPOriginals, version uint32, visit func(packetview.TCPOriginalRecord)) (gopacket.CaptureInfo, error) {
	var completion gopacket.CaptureInfo
	if err := validateLiveTCPHeader(packet, group, version); err != nil {
		return completion, err
	}
	var ordinal uint64
	var frameBytes int
	for i, record := range group.Records {
		if record == nil || len(record.ProtoReflect().GetUnknown()) != 0 || len(record.Data) == 0 ||
			len(record.Data) > constants.MaxGRPCMessageSize-frameBytes || i > 0 && record.PhysicalOrdinal <= ordinal {
			return completion, errors.New("invalid live TCP SIP record ordering or size")
		}
		var fragmentCompletion packetview.TCPFragmentCompletion
		if record.FragmentCompletionOrdinal != nil {
			if version != LiveTCPFragmentOriginalsVersion || *record.FragmentCompletionOrdinal < record.PhysicalOrdinal {
				return completion, errors.New("invalid TCP SIP fragment membership for the live packet profile")
			}
			fragmentCompletion = packetview.TCPFragmentCompletion{Ordinal: *record.FragmentCompletionOrdinal, Known: true}
		}
		ci, known, err := infoFromProto(record.Capture)
		if err != nil || !known || ci.Timestamp.IsZero() || len(record.Data) != ci.CaptureLength || ci.CaptureLength != ci.Length ||
			uint32(ci.InterfaceIndex) != packet.InterfaceIndex {
			return completion, errors.New("invalid live TCP SIP record capture information")
		}
		if record.PhysicalOrdinal == group.CompletionOrdinal {
			completion = ci
		}
		if visit != nil {
			visit(packetview.TCPOriginalRecord{Data: record.Data, Capture: ci, PhysicalOrdinal: record.PhysicalOrdinal, FragmentCompletion: fragmentCompletion})
		}
		ordinal, frameBytes = record.PhysicalOrdinal, frameBytes+len(record.Data)
	}
	if completion.Timestamp.IsZero() || packet.TimestampNs != exactLegacyTimestamp(completion.Timestamp) {
		return completion, errors.New("logical live TCP SIP time differs from the completing physical capture")
	}
	return completion, nil
}

// LiveTCPRecords borrows immutable member frames and returns the claimed
// completing record's exact capture time. Reconstruction must still confirm it.
func LiveTCPRecords(packet *data.CapturedPacket) ([]packetview.TCPOriginalRecord, gopacket.CaptureInfo, error) {
	return LiveTCPRecordsForVersion(packet, LiveTCPOriginalsVersion)
}

// LiveTCPRecordsForVersion borrows records for an exact live profile.
func LiveTCPRecordsForVersion(packet *data.CapturedPacket, version uint32) ([]packetview.TCPOriginalRecord, gopacket.CaptureInfo, error) {
	if !SupportsBestEffortLiveTCPOriginalsVersion(version) {
		return nil, gopacket.CaptureInfo{}, ErrLiveTCPOriginalsUnsupported
	}
	group := packet.GetLiveTcpOriginals()
	if group == nil || len(group.Records) > MaxLiveTCPOriginalRecords {
		return nil, gopacket.CaptureInfo{}, errors.New("invalid live TCP SIP group size")
	}
	records := make([]packetview.TCPOriginalRecord, 0, len(group.Records))
	completion, err := visitLiveTCPRecords(packet, group, version, func(record packetview.TCPOriginalRecord) {
		records = append(records, record)
	})
	if err != nil {
		return nil, gopacket.CaptureInfo{}, err
	}
	return records, completion, nil
}

// BorrowLiveTCPOriginals builds the sidecar without copying member bytes. The
// adapter acquires its own copies once it verifies the complete output batch.
func BorrowLiveTCPOriginals(packet *data.CapturedPacket, originals []*packetview.OriginalRecord, ordinals []uint64, provenance packetview.LiveTCPProvenance) (*data.LiveTCPOriginals, error) {
	return BorrowLiveTCPOriginalsForVersion(packet, originals, ordinals, nil, provenance, LiveTCPOriginalsVersion)
}

// BorrowLiveTCPOriginalsForVersion builds the immutable direct live wire
// view, including optional fragment membership parallel to native records.
func BorrowLiveTCPOriginalsForVersion(packet *data.CapturedPacket, originals []*packetview.OriginalRecord, ordinals []uint64, completions []packetview.TCPFragmentCompletion, provenance packetview.LiveTCPProvenance, version uint32) (*data.LiveTCPOriginals, error) {
	if !SupportsBestEffortLiveTCPOriginalsVersion(version) || len(completions) != 0 && version != LiveTCPFragmentOriginalsVersion {
		return nil, ErrLiveTCPOriginalsUnsupported
	}
	if len(originals) == 0 || len(originals) > MaxLiveTCPOriginalRecords || len(originals) != len(ordinals) {
		return nil, errors.New("invalid live TCP SIP originals count")
	}
	if len(completions) != 0 && len(completions) != len(originals) {
		return nil, errors.New("TCP SIP fragment membership has a different record count")
	}
	group := &data.LiveTCPOriginals{
		Version: version, CaptureEpoch: provenance.CaptureEpoch, HandleIndex: provenance.HandleIndex,
		PolicyGeneration: provenance.PolicyGeneration, OriginalLinkType: uint32(layers.LinkTypeEthernet),
		CompletionOrdinal: provenance.CompletionOrdinal, Records: make([]*data.LiveTCPRecord, 0, len(originals)),
	}
	for i, record := range originals {
		if record == nil || record.LinkType() != layers.LinkTypeEthernet {
			return nil, errors.New("live TCP SIP record has a different link type")
		}
		recipe := record.Recipe()
		if recipe.Version != packetview.Version || len(recipe.Steps) != 0 {
			return nil, errors.New("live TCP SIP record has a transformed view")
		}
		ci, err := infoToProto(record.CaptureInfo(), true)
		if err != nil {
			return nil, err
		}
		wireRecord := &data.LiveTCPRecord{Data: record.Data(), Capture: ci, PhysicalOrdinal: ordinals[i]}
		if len(completions) != 0 && completions[i].Known {
			wireRecord.FragmentCompletionOrdinal = proto.Uint64(completions[i].Ordinal)
		}
		group.Records = append(group.Records, wireRecord)
	}
	if _, err := visitLiveTCPRecords(packet, group, version, nil); err != nil {
		return nil, err
	}
	return group, nil
}
