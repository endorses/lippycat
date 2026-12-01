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
	return ValidateDurablePacketBatchWireWithOriginals(raw, file, fileGroups, liveGroups, tcp, 0)
}

// ValidateDurablePacketBatchWireWithOriginals bounds prepared representations
// before protobuf decoding. Each batch must use a single physical profile.
func ValidateDurablePacketBatchWireWithOriginals(raw []byte, file, fileGroups, liveGroups, offlineTCP, liveTCP uint32) error {
	_, _, err := validateDurablePacketBatchWire(raw, file, fileGroups, liveGroups, durableTCPProfile{version: offlineTCP}, durableTCPProfile{version: liveTCP})
	return err
}

// DurablePacketBatchOfflineTCPVersion preflights a stored batch and returns
// its actual finite TCP profile, or zero when absent. A store prepared for
// v2 may recover v1 and v2 batches independently. A negotiated stream should
// use the exact ValidateDurablePacketBatchWireWithOriginals validator.
func DurablePacketBatchOfflineTCPVersion(raw []byte, file, fileGroups, liveGroups, maxOfflineTCP, liveTCP uint32) (uint32, error) {
	version, _, err := validateDurablePacketBatchWire(raw, file, fileGroups, liveGroups, durableTCPProfile{version: maxOfflineTCP, allowOlder: true}, durableTCPProfile{version: liveTCP})
	return version, err
}

// DurablePacketBatchTCPVersions preflights a stored batch and returns its
// actual finite and live TCP versions. Each prepared maximum permits older
// batches of that profile during recovery. The absent profile returns zero.
func DurablePacketBatchTCPVersions(raw []byte, file, fileGroups, liveGroups, maxOfflineTCP, maxLiveTCP uint32) (offlineTCP, liveTCP uint32, err error) {
	return validateDurablePacketBatchWire(raw, file, fileGroups, liveGroups, durableTCPProfile{version: maxOfflineTCP, allowOlder: true}, durableTCPProfile{version: maxLiveTCP, allowOlder: true})
}

func validateDurablePacketBatchWire(raw []byte, file, fileGroups, liveGroups uint32, offlineTCP, liveTCP durableTCPProfile) (uint32, uint32, error) {
	if offlineTCP.version == 0 && liveGroups == 0 && liveTCP.version == 0 {
		return 0, 0, ValidateDurableOfflineBatchWire(raw, file, fileGroups)
	}
	if err := validateDurableProfiles(file, fileGroups, liveGroups, offlineTCP.version, liveTCP.version); err != nil {
		return 0, 0, err
	}
	scan := durableProfileScan{
		file: file != 0, fileGroups: fileGroups != 0, liveGroups: liveGroups != 0,
		offlineTCP: offlineTCP, liveTCP: liveTCP,
	}
	if err := scan.scan(raw, offlineBatchSchema); err != nil {
		return 0, 0, err
	}
	return scan.offlineTCP.detected, scan.liveTCP.detected, nil
}

func ValidateDurablePacketBatchHeaders(batch *data.PacketBatch, file, fileGroups, liveGroups uint32) error {
	return ValidateDurablePacketBatchHeadersWithTCPOriginals(batch, file, fileGroups, liveGroups, 0)
}

// ValidateDurablePacketBatchHeadersWithTCPOriginals checks the selected
// representation without reconstructing the TCP payload.
func ValidateDurablePacketBatchHeadersWithTCPOriginals(batch *data.PacketBatch, file, fileGroups, liveGroups, tcp uint32) error {
	return ValidateDurablePacketBatchHeadersWithOriginals(batch, file, fileGroups, liveGroups, tcp, 0)
}

// ValidateDurablePacketBatchHeadersWithOriginals permits the spool to check
// a selected representation before assigning its durable batch identity.
func ValidateDurablePacketBatchHeadersWithOriginals(batch *data.PacketBatch, file, fileGroups, liveGroups, offlineTCP, liveTCP uint32) error {
	if offlineTCP == 0 && liveGroups == 0 && liveTCP == 0 {
		return ValidateDurableOfflineBatchHeaders(batch, file, fileGroups)
	}
	if err := validateDurableProfiles(file, fileGroups, liveGroups, offlineTCP, liveTCP); err != nil {
		return err
	}
	if liveTCP != 0 && HasLiveTCPOriginals(batch) {
		return validateDurableLiveTCPBatch(batch, false, liveTCP)
	}
	if offlineTCP != 0 && HasOfflineTCPOriginals(batch) {
		if err := validateDurableTCPBatch(batch); err != nil {
			return err
		}
		for i, packet := range batch.Packets {
			value, err := validateFilePacketHeader(packet)
			if err == nil && packet.PacketViewRecipe != nil {
				_, err = RecipeFromProto(packet.PacketViewRecipe)
			}
			if err == nil && packet.OfflineTcpOriginals != nil {
				err = validateOfflineTCPGroup(packet, value, offlineTCP)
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
	return ValidateDurablePacketBatchWithOriginals(batch, file, fileGroups, liveGroups, tcp, 0)
}

// ValidateDurablePacketBatchWithOriginals checks an assigned batch against the
// prepared profiles. Custody owners separately verify physical reconstruction.
func ValidateDurablePacketBatchWithOriginals(batch *data.PacketBatch, file, fileGroups, liveGroups, offlineTCP, liveTCP uint32) error {
	if offlineTCP == 0 && liveGroups == 0 && liveTCP == 0 {
		return ValidateDurableOfflineBatch(batch, file, fileGroups)
	}
	if err := validateDurableProfiles(file, fileGroups, liveGroups, offlineTCP, liveTCP); err != nil {
		return err
	}
	if liveTCP != 0 && HasLiveTCPOriginals(batch) {
		return validateDurableLiveTCPBatch(batch, true, liveTCP)
	}
	if offlineTCP != 0 && HasOfflineTCPOriginals(batch) {
		if err := validateDurableTCPBatch(batch); err != nil {
			return err
		}
		return ValidateBatchWithOfflineTCPOriginalsForVersion(batch, OriginalPacketViewProfile, offlineTCP)
	}
	if liveGroups == 0 || !HasLiveFragmentOriginals(batch) {
		return ValidateDurableOfflineBatch(batch, file, fileGroups)
	}
	return ValidateBatchWithLiveFragmentOriginals(batch, OriginalPacketViewProfile)
}

func validateDurableProfiles(file, fileGroups, liveGroups, offlineTCP, liveTCP uint32) error {
	if offlineTCP != 0 && (offlineTCP != OfflineTCPOriginalsVersion && offlineTCP != OfflineTCPFragmentOriginalsVersion || file != OfflineProvenanceVersion) {
		return ErrOfflineTCPOriginalsUnsupported
	}
	if liveTCP != 0 && liveTCP != LiveTCPOriginalsVersion && liveTCP != LiveTCPFragmentOriginalsVersion {
		return ErrLiveTCPOriginalsUnsupported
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
	if !ordinaryTCPPolicy(batch.SignedCapturePolicy) {
		return errors.New("finite TCP SIP custody requires an ordinary capture policy")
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

// ValidateDurableLiveTCPBatch checks a selected live stream, including ordinary
// fallback batches that carry no physical TCP groups.
func ValidateDurableLiveTCPBatch(batch *data.PacketBatch, version uint32) error {
	if batch == nil || !SupportsBestEffortLiveTCPOriginalsVersion(version) {
		return ErrLiveTCPOriginalsUnsupported
	}
	return validateDurableLiveTCPBatch(batch, true, version)
}

func validateDurableLiveTCPBatch(batch *data.PacketBatch, requireIdentity bool, version uint32) error {
	if len(batch.ProtoReflect().GetUnknown()) != 0 || !ordinaryTCPPolicy(batch.SignedCapturePolicy) ||
		batch.MonitorEventAnalysis != data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_UNSPECIFIED || len(batch.LearnedEvidenceVersions) != 0 {
		return ErrLiveTCPOriginalsUnsupported
	}
	for i, packet := range batch.Packets {
		if packet == nil || len(packet.ProtoReflect().GetUnknown()) != 0 || len(packet.CaptureSelectionProof) != 0 || packet.LearnedCaptureEvidence != nil {
			return fmt.Errorf("packet %d: %w", i, ErrLiveTCPOriginalsUnsupported)
		}
		if packet.LiveTcpOriginals != nil && (packet.GetMetadata().GetSip() == nil ||
			len(packet.Metadata.ProtoReflect().GetUnknown()) != 0 || len(packet.Metadata.Sip.ProtoReflect().GetUnknown()) != 0) {
			return fmt.Errorf("packet %d: invalid live TCP SIP custody annotations", i)
		}
	}
	return validateLiveTCPBatch(batch, requireIdentity, version)
}

func ordinaryTCPPolicy(raw []byte) bool {
	if len(raw) == 0 {
		return true
	}
	policy, err := filterpolicy.DecodeSignedSnapshot(raw)
	snapshot := policy.GetSnapshot()
	return err == nil && snapshot != nil && (snapshot.OwnerKind == "" || snapshot.OwnerKind == "shared")
}
