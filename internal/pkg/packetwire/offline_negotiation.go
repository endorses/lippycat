package packetwire

import (
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
)

func NormalizeOfflineProvenanceVersion(version uint32) (uint32, error) {
	if version > OfflineProvenanceVersion {
		return 0, fmt.Errorf("%w: version %d", ErrOfflineProvenanceUnsupported, version)
	}
	return version, nil
}

func NegotiateOfflineProvenanceVersion(offered uint32, limits ...uint32) (uint32, error) {
	version, err := NormalizeOfflineProvenanceVersion(offered)
	if err != nil {
		return 0, err
	}
	for _, limit := range limits {
		bound, err := NormalizeOfflineProvenanceVersion(limit)
		if err != nil {
			return 0, err
		}
		version = min(version, bound)
	}
	return version, nil
}

func ValidateOfflineProvenanceSelection(offered, selected uint32) (uint32, error) {
	limit, err := NormalizeOfflineProvenanceVersion(offered)
	if err != nil {
		return 0, err
	}
	version, err := NormalizeOfflineProvenanceVersion(selected)
	if err != nil {
		return 0, err
	}
	if version > limit {
		return 0, fmt.Errorf("%w: selection %d exceeds offer %d", ErrOfflineProvenanceUnsupported, version, limit)
	}
	return version, nil
}

func PeerOfflineProvenanceVersion(peer any) uint32 {
	if peer, ok := peer.(interface{ OfflineProvenanceVersion() uint32 }); ok {
		return peer.OfflineProvenanceVersion()
	}
	return 0
}

// ValidateBatchRepresentations admits file sidecars only at an independently
// selected boundary. Ordinary callers keep the stricter legacy view validator.
// Validation never changes the signed batch or its original representation.
func ValidateBatchRepresentations(batch *data.PacketBatch, view, offline uint32) error {
	return validateBatchRepresentations(batch, view, offline, false)
}

func validateBatchRepresentations(batch *data.PacketBatch, view, offline uint32, allowFragments bool) error {
	profile, err := NormalizePacketViewProfile(view)
	if err != nil {
		return err
	}
	version, err := NormalizeOfflineProvenanceVersion(offline)
	if err != nil {
		return err
	}
	if version == 0 {
		return ValidateBatchPacketViews(batch, profile)
	}
	if profile != OriginalPacketViewProfile {
		return fmt.Errorf("%w: file provenance requires original packet views", ErrPacketViewUnsupported)
	}
	if err := validateOfflineProvenanceBatch(batch, version, allowFragments); err != nil {
		return err
	}
	if batch == nil {
		return nil
	}
	for i, packet := range batch.Packets {
		if packet == nil || packet.OfflineProvenance != nil || packet.PacketViewRecipe == nil {
			continue
		}
		if _, err := AnalysisPacket(packet); err != nil {
			return fmt.Errorf("packet %d recipe: %w", i, err)
		}
	}
	return nil
}

// HasOfflineProvenance identifies actual physical file records, independent of
// the store or stream capability selected for a mixed legacy backlog.
func HasOfflineProvenance(batch *data.PacketBatch) bool {
	if batch == nil {
		return false
	}
	for _, packet := range batch.Packets {
		if packet != nil && packet.OfflineProvenance != nil {
			return true
		}
	}
	return false
}
