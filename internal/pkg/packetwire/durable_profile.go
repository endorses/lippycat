package packetwire

import (
	"errors"
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	"google.golang.org/protobuf/proto"
)

// ValidateDurablePacketBatchWire bounds each sidecar before protobuf decoding.
// A prepared store can contain separate file and live batches in any order.
func ValidateDurablePacketBatchWire(raw []byte, file, fileGroups, liveGroups uint32) error {
	return ValidateDurablePacketBatchWireWithTCPOriginals(raw, file, fileGroups, liveGroups, 0)
}

// ValidateDurablePacketBatchWireWithTCPOriginals extends the bounded custody
// preflight to prepared finite TCP SIP groups.
func ValidateDurablePacketBatchWireWithTCPOriginals(raw []byte, file, fileGroups, liveGroups, tcp uint32) error {
	if tcp == 0 && liveGroups == 0 {
		return ValidateDurableOfflineBatchWire(raw, file, fileGroups)
	}
	if err := validateDurableProfiles(file, fileGroups, liveGroups, tcp); err != nil {
		return err
	}
	scan := durableProfileScan{file: file != 0, fileGroups: fileGroups != 0, liveGroups: liveGroups != 0, tcp: tcp != 0}
	return scan.scan(raw, offlineBatchSchema)
}

func ValidateDurablePacketBatchHeaders(batch *data.PacketBatch, file, fileGroups, liveGroups uint32) error {
	return ValidateDurablePacketBatchHeadersWithTCPOriginals(batch, file, fileGroups, liveGroups, 0)
}

// ValidateDurablePacketBatchHeadersWithTCPOriginals checks the selected
// representation without reconstructing the TCP payload.
func ValidateDurablePacketBatchHeadersWithTCPOriginals(batch *data.PacketBatch, file, fileGroups, liveGroups, tcp uint32) error {
	if tcp == 0 && liveGroups == 0 {
		return ValidateDurableOfflineBatchHeaders(batch, file, fileGroups)
	}
	if err := validateDurableProfiles(file, fileGroups, liveGroups, tcp); err != nil {
		return err
	}
	if tcp != 0 && HasOfflineTCPOriginals(batch) {
		if err := validateDurableTCPBatch(batch); err != nil {
			return err
		}
		for i, packet := range batch.Packets {
			value, err := validateFilePacketHeader(packet)
			if err == nil && packet.PacketViewRecipe != nil {
				_, err = RecipeFromProto(packet.PacketViewRecipe)
			}
			if err == nil && packet.OfflineTcpOriginals != nil {
				err = validateOfflineTCPGroup(packet, value)
			}
			if err != nil {
				return fmt.Errorf("packet %d: %w", i, err)
			}
		}
		return nil
	}
	if liveGroups == 0 || !HasLiveFragmentOriginals(batch) {
		return ValidateDurableOfflineBatchHeaders(batch, file, fileGroups)
	}
	// The spool assigns the authenticated origin identity at admission.
	return validateLiveFragmentBatchHeaders(batch, false)
}

func ValidateDurablePacketBatch(batch *data.PacketBatch, file, fileGroups, liveGroups uint32) error {
	return ValidateDurablePacketBatchWithTCPOriginals(batch, file, fileGroups, liveGroups, 0)
}

// ValidateDurablePacketBatchWithTCPOriginals accepts the prepared profiles
// independently. Custody owners verify exact TCP reconstruction at admission.
func ValidateDurablePacketBatchWithTCPOriginals(batch *data.PacketBatch, file, fileGroups, liveGroups, tcp uint32) error {
	if tcp == 0 && liveGroups == 0 {
		return ValidateDurableOfflineBatch(batch, file, fileGroups)
	}
	if err := validateDurableProfiles(file, fileGroups, liveGroups, tcp); err != nil {
		return err
	}
	if tcp != 0 && HasOfflineTCPOriginals(batch) {
		if err := validateDurableTCPBatch(batch); err != nil {
			return err
		}
		return ValidateBatchWithOfflineTCPOriginals(batch, OriginalPacketViewProfile)
	}
	if liveGroups == 0 || !HasLiveFragmentOriginals(batch) {
		return ValidateDurableOfflineBatch(batch, file, fileGroups)
	}
	return ValidateBatchWithLiveFragmentOriginals(batch, OriginalPacketViewProfile)
}

func validateDurableProfiles(file, fileGroups, liveGroups, tcp uint32) error {
	if tcp != 0 && (tcp != OfflineTCPOriginalsVersion || file != OfflineProvenanceVersion) {
		return ErrOfflineTCPOriginalsUnsupported
	}
	if liveGroups != 0 && liveGroups != LiveFragmentOriginalsVersion {
		return ErrLiveFragmentOriginalsUnsupported
	}
	if _, err := NormalizeOfflineProvenanceVersion(file); err != nil {
		return err
	}
	if fileGroups != 0 && (fileGroups != FragmentOriginalsVersion || file != OfflineProvenanceVersion) {
		return ErrFragmentOriginalsUnsupported
	}
	return nil
}

func validateDurableTCPBatch(batch *data.PacketBatch) error {
	if proto.Size(batch) > constants.MaxGRPCMessageSize {
		return errors.New("finite TCP SIP custody batch exceeds the gRPC message limit")
	}
	if len(batch.ProtoReflect().GetUnknown()) != 0 ||
		batch.MonitorEventAnalysis != data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_UNSPECIFIED || len(batch.LearnedEvidenceVersions) != 0 {
		return ErrOfflineTCPOriginalsUnsupported
	}
	if len(batch.SignedCapturePolicy) != 0 {
		policy, err := filterpolicy.DecodeSignedSnapshot(batch.SignedCapturePolicy)
		snapshot := policy.GetSnapshot()
		if err != nil || snapshot == nil || snapshot.OwnerKind != "" && snapshot.OwnerKind != "shared" {
			return errors.New("finite TCP SIP custody requires an ordinary capture policy")
		}
	}
	for i, packet := range batch.Packets {
		if packet == nil || len(packet.ProtoReflect().GetUnknown()) != 0 {
			return fmt.Errorf("packet %d: invalid finite TCP SIP custody envelope", i)
		}
		if packet.GetOfflineFragmentOriginals() != nil {
			return fmt.Errorf("packet %d: %w", i, ErrFragmentOriginalsUnsupported)
		}
		if len(packet.GetCaptureSelectionProof()) != 0 || packet.GetLearnedCaptureEvidence() != nil ||
			packet.GetOfflineTcpOriginals() != nil && (packet.GetTlsKeys() != nil || packet.GetRadius() != nil) {
			return fmt.Errorf("packet %d: %w", i, ErrOfflineTCPOriginalsUnsupported)
		}
		if packet.OfflineTcpOriginals != nil && (packet.Metadata == nil || packet.Metadata.Sip == nil ||
			len(packet.Metadata.ProtoReflect().GetUnknown()) != 0 || len(packet.Metadata.Sip.ProtoReflect().GetUnknown()) != 0) {
			return fmt.Errorf("packet %d: invalid finite TCP SIP custody annotations", i)
		}
	}
	return nil
}
