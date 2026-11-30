package wire

import (
	"errors"
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/learnedrules"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
)

func AcceptEvidenceVersions(offered []uint32) []uint32 {
	for _, v := range offered {
		if v == EvidenceVersion {
			return []uint32{EvidenceVersion}
		}
	}
	return nil
}

// ValidateBatchEvidence runs before custody or forwarding: protobuf unknown-field
// preservation alone cannot establish that a receiver validates evidence.
func ValidateBatchEvidence(batch *data.PacketBatch, accepted []uint32) error {
	if batch == nil {
		return learnedrules.ErrInvalid
	}
	supported := len(AcceptEvidenceVersions(accepted)) > 0
	for _, packet := range batch.Packets {
		if packet == nil {
			return learnedrules.ErrInvalid
		}
		if packet.LearnedCaptureEvidence == nil {
			continue
		}
		if !supported {
			return learnedrules.ErrUnsupported
		}
		if len(packet.CaptureSelectionProof) > 0 {
			return learnedrules.ErrInvalid
		}
		if err := ValidateEvidence(packet.LearnedCaptureEvidence, DefaultEvidenceLimits); err != nil {
			return err
		}
	}
	return nil
}

// PacketStream rejects evidence-dependent packets when readiness did not
// acknowledge the typed format. It never rewrites a packet into legacy evidence.
type PacketStream struct {
	data.DataService_StreamPacketsClient
	versions []uint32
	bits     uint32
	profile  uint32
	widthErr error
}

func NewPacketStream(stream data.DataService_StreamPacketsClient, versions []uint32, selected ...uint32) *PacketStream {
	bits := packetwire.LegacyLinkTypeBits
	if len(selected) > 0 {
		bits = selected[0]
	}
	bits, err := packetwire.NormalizeLinkTypeBits(bits)
	var profile uint32
	if len(selected) > 1 {
		profile = selected[1]
	}
	profile, profileErr := packetwire.NormalizePacketViewProfile(profile)
	if err == nil {
		err = profileErr
	}
	return &PacketStream{DataService_StreamPacketsClient: stream, versions: AcceptEvidenceVersions(versions), bits: bits, profile: profile, widthErr: err}
}
func (s *PacketStream) RawLinkTypeBits() uint32   { return s.bits }
func (s *PacketStream) PacketViewProfile() uint32 { return s.profile }
func (s *PacketStream) Recv() (*data.StreamControl, error) {
	if s.widthErr != nil {
		return nil, s.widthErr
	}
	control, err := s.DataService_StreamPacketsClient.Recv()
	if err == nil && (control == nil || control.RawLinkTypeBits != 0 || control.PacketViewProfile != 0 || control.OfflineProvenanceVersion != 0 || control.FragmentOriginalsVersion != 0 || control.FragmentViewRecipeVersion != 0 || control.LiveFragmentOriginalsVersion != 0) {
		return nil, errors.New("raw packet negotiation changed after readiness")
	}
	return control, err
}
func (s *PacketStream) LearnedEvidenceVersions() []uint32 {
	return append([]uint32(nil), s.versions...)
}
func (s *PacketStream) Send(batch *data.PacketBatch) error {
	if s.widthErr != nil {
		return s.widthErr
	}
	if err := packetwire.ValidateBatchLinkTypes(batch, s.bits); err != nil {
		return err
	}
	if err := packetwire.ValidateBatchPacketViews(batch, s.profile); err != nil {
		return err
	}
	if err := ValidateBatchEvidence(batch, s.versions); err != nil {
		return err
	}
	return s.DataService_StreamPacketsClient.Send(batch)
}
