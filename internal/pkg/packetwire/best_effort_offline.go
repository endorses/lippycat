package packetwire

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/endorses/lippycat/api/gen/data"
)

// MaxTransportIdentifierBytes bounds transport source and pass labels. The
// physical file sidecar has independent observation-scope limits.
const MaxTransportIdentifierBytes = 256

const BestEffortReplayRelayVersion uint32 = 1

// BestEffortReplayIdentity describes a single file pass on packet transport.
// Its labels are independent of physical record facts and grant no authority.
type BestEffortReplayIdentity struct {
	ProducerSessionID string
	CaptureEpoch      string
}

// ValidateBestEffortReplayRelayOpen checks the origin and separate finite
// packet profiles before a relay can admit a pass or forward its open.
func ValidateBestEffortReplayRelayOpen(open *data.BestEffortReplayRelayOpen) (BestEffortReplayIdentity, error) {
	if open == nil || len(open.ProtoReflect().GetUnknown()) != 0 {
		return BestEffortReplayIdentity{}, errors.New("invalid best-effort replay relay open")
	}
	id := BestEffortReplayIdentity{ProducerSessionID: open.ProducerSessionId, CaptureEpoch: open.CaptureEpoch}
	if !id.valid(open.Origin) {
		return BestEffortReplayIdentity{}, errors.New("best-effort replay relay requires an origin, producer session and capture epoch")
	}
	if open.OfflineProvenanceVersion != OfflineProvenanceVersion {
		return BestEffortReplayIdentity{}, ErrOfflineProvenanceUnsupported
	}
	if version := open.GetOfflineTcpOriginalsVersion(); version != 0 &&
		(!SupportsBestEffortOfflineTCPOriginalsVersion(version) || open.FragmentOriginalsVersion != 0 || open.FragmentViewRecipeVersion != 0) {
		return BestEffortReplayIdentity{}, ErrOfflineTCPOriginalsUnsupported
	}
	if open.FragmentOriginalsVersion != 0 && open.FragmentOriginalsVersion != FragmentOriginalsVersion {
		return BestEffortReplayIdentity{}, ErrFragmentOriginalsUnsupported
	}
	if open.FragmentViewRecipeVersion != 0 && (open.FragmentOriginalsVersion == 0 || open.FragmentViewRecipeVersion != FragmentViewRecipeVersion) {
		return BestEffortReplayIdentity{}, ErrFragmentViewRecipeUnsupported
	}
	return id, nil
}

func ValidateBestEffortReplayRelayBatchEnvelope(message *data.RelayPacketMessage, relayID string) (*data.PacketBatch, error) {
	if message == nil || message.GetProtocolVersion() != 1 || message.GetRelayId() != relayID || message.GetBatch() == nil ||
		message.BestEffortReplayOpen != nil || message.LiveFragmentOriginalsVersion != 0 || message.LiveFragmentOrigin != "" ||
		message.LiveTcpOriginalsVersion != 0 || message.LiveTcpOrigin != "" ||
		message.RawLinkTypeBits != 0 || message.PacketViewProfile != 0 || len(message.LearnedEvidenceVersions) != 0 || len(message.ProtoReflect().GetUnknown()) != 0 {
		return nil, errors.New("best-effort replay relay envelope changed after readiness")
	}
	return message.Batch, nil
}

// OpenBatch constructs the explicit payload-free replay request. Ordinary
// sequence-zero probes leave both capture-lifetime fields empty.
func (id BestEffortReplayIdentity) OpenBatch(hunterID string) (*data.PacketBatch, error) {
	if !id.valid(hunterID) {
		return nil, errors.New("best-effort replay requires a hunter, producer session and capture epoch")
	}
	return &data.PacketBatch{HunterId: hunterID, ProducerSessionId: id.ProducerSessionID, CaptureEpoch: id.CaptureEpoch}, nil
}

// ParseBestEffortReplayOpen recognizes explicit intent even when only one
// label was supplied. A malformed request must fail instead of falling back.
func ParseBestEffortReplayOpen(batch *data.PacketBatch) (BestEffortReplayIdentity, bool, error) {
	if batch == nil || batch.Sequence != 0 || batch.ProducerSessionId == "" && batch.CaptureEpoch == "" {
		return BestEffortReplayIdentity{}, false, nil
	}
	id := BestEffortReplayIdentity{ProducerSessionID: batch.ProducerSessionId, CaptureEpoch: batch.CaptureEpoch}
	if !id.valid(batch.HunterId) || batch.TimestampNs != 0 || len(batch.Packets) != 0 || batch.Stats != nil || batch.MonitorEventAnalysis != data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_UNSPECIFIED || len(batch.SignedCapturePolicy) != 0 || len(batch.LearnedEvidenceVersions) != 0 || len(batch.ProtoReflect().GetUnknown()) != 0 {
		return BestEffortReplayIdentity{}, true, errors.New("invalid best-effort replay stream open")
	}
	return id, true, nil
}

// ValidateBatch pins the transport lineage and excludes legacy packets.
// Representations, evidence and registration are checked at their own ingress
// boundaries before processing.
func (id BestEffortReplayIdentity) ValidateBatch(hunterID string, batch *data.PacketBatch) error {
	if batch == nil || batch.Sequence == 0 || batch.HunterId != hunterID || batch.ProducerSessionId != id.ProducerSessionID || batch.CaptureEpoch != id.CaptureEpoch || !id.valid(hunterID) {
		return errors.New("best-effort replay packet batch changed its stream identity")
	}
	if len(batch.Packets) == 0 || batch.MonitorEventAnalysis != data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_UNSPECIFIED || len(batch.LearnedEvidenceVersions) != 0 || len(batch.ProtoReflect().GetUnknown()) != 0 {
		return errors.New("invalid best-effort replay packet batch")
	}
	for _, packet := range batch.Packets {
		if packet == nil || packet.OfflineProvenance == nil {
			return errors.New("best-effort replay packet requires its original file provenance")
		}
	}
	return nil
}

func (id BestEffortReplayIdentity) valid(hunterID string) bool {
	for _, value := range [...]string{hunterID, id.ProducerSessionID, id.CaptureEpoch} {
		if value == "" || len(value) > MaxTransportIdentifierBytes || !utf8.ValidString(value) || strings.ContainsFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return false
		}
	}
	return true
}

// SupportsBestEffortOfflineTCPOriginalsVersion reports which exact TCP sidecar
// versions a best-effort file replay can negotiate.
func SupportsBestEffortOfflineTCPOriginalsVersion(version uint32) bool {
	return version == OfflineTCPOriginalsVersion || version == OfflineTCPFragmentOriginalsVersion
}
