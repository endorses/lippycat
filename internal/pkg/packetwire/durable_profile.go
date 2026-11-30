package packetwire

import "github.com/endorses/lippycat/api/gen/data"

// ValidateDurablePacketBatchWire bounds each sidecar before protobuf decoding.
// A prepared store can contain separate file and live batches in any order.
func ValidateDurablePacketBatchWire(raw []byte, file, fileGroups, liveGroups uint32) error {
	if liveGroups == 0 {
		return ValidateDurableOfflineBatchWire(raw, file, fileGroups)
	}
	if err := validateDurableLiveProfiles(file, fileGroups, liveGroups); err != nil {
		return err
	}
	scan := durableProfileScan{file: file != 0, fileGroups: fileGroups != 0, liveGroups: true}
	return scan.scan(raw, offlineBatchSchema)
}

func ValidateDurablePacketBatchHeaders(batch *data.PacketBatch, file, fileGroups, liveGroups uint32) error {
	if liveGroups == 0 {
		return ValidateDurableOfflineBatchHeaders(batch, file, fileGroups)
	}
	if err := validateDurableLiveProfiles(file, fileGroups, liveGroups); err != nil {
		return err
	}
	if !HasLiveFragmentOriginals(batch) {
		return ValidateDurableOfflineBatchHeaders(batch, file, fileGroups)
	}
	// The spool assigns the authenticated origin identity at admission.
	return validateLiveFragmentBatchHeaders(batch, false)
}

func ValidateDurablePacketBatch(batch *data.PacketBatch, file, fileGroups, liveGroups uint32) error {
	if liveGroups == 0 {
		return ValidateDurableOfflineBatch(batch, file, fileGroups)
	}
	if err := validateDurableLiveProfiles(file, fileGroups, liveGroups); err != nil {
		return err
	}
	if !HasLiveFragmentOriginals(batch) {
		return ValidateDurableOfflineBatch(batch, file, fileGroups)
	}
	return ValidateBatchWithLiveFragmentOriginals(batch, OriginalPacketViewProfile)
}

func validateDurableLiveProfiles(file, fileGroups, liveGroups uint32) error {
	if liveGroups != LiveFragmentOriginalsVersion {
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
