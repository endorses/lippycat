//go:build hunter || all

package connection

import (
	"errors"

	"github.com/endorses/lippycat/api/gen/data"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
)

// liveOriginalsStream owns the immutable capability selection for one
// authenticated stream. A reconnect always supplies a new selection.
type liveOriginalsStream struct {
	data.DataService_StreamPacketsClient
	bits uint32
	tcp  bool
}

func (s *liveOriginalsStream) RawLinkTypeBits() uint32 { return s.bits }
func (*liveOriginalsStream) PacketViewProfile() uint32 { return packetwire.OriginalPacketViewProfile }
func (s *liveOriginalsStream) LiveFragmentOriginalsVersion() uint32 {
	if s.tcp {
		return 0
	}
	return packetwire.LiveFragmentOriginalsVersion
}
func (s *liveOriginalsStream) LiveTCPOriginalsVersion() uint32 {
	if s.tcp {
		return packetwire.LiveTCPOriginalsVersion
	}
	return 0
}

func (s *liveOriginalsStream) Send(batch *data.PacketBatch) error {
	if err := packetwire.ValidateBatchLinkTypes(batch, s.bits); err != nil {
		return err
	}
	if s.tcp {
		if err := packetwire.ValidateBatchWithLiveTCPOriginals(batch, s.PacketViewProfile()); err != nil {
			return err
		}
	} else if err := packetwire.ValidateBatchWithLiveFragmentOriginals(batch, s.PacketViewProfile()); err != nil {
		return err
	}
	if err := learnedwire.ValidateBatchEvidence(batch, nil); err != nil {
		return err
	}
	return s.DataService_StreamPacketsClient.Send(batch)
}

func (s *liveOriginalsStream) Recv() (*data.StreamControl, error) {
	control, err := s.DataService_StreamPacketsClient.Recv()
	if err != nil {
		return nil, err
	}
	if control == nil || len(control.ProtoReflect().GetUnknown()) != 0 || len(control.LearnedEvidenceVersions) != 0 || control.RawLinkTypeBits != 0 || control.PacketViewProfile != 0 || control.OfflineProvenanceVersion != 0 ||
		control.FragmentOriginalsVersion != 0 || control.FragmentViewRecipeVersion != 0 || control.LiveFragmentOriginalsVersion != 0 || control.OfflineTcpOriginalsVersion != 0 || control.LiveTcpOriginalsVersion != 0 {
		return nil, errors.New("live packet negotiation changed after readiness")
	}
	return control, nil
}
