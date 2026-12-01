package upstream

import (
	"context"
	"fmt"

	"github.com/endorses/lippycat/api/gen/data"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc"
)

// relayStream keeps origin batches intact while authenticating the immediate
// hop separately. One sender owns Send and CloseSend after generation commit.
type relayStream struct {
	data.RelayDataService_StreamRelayPacketsClient
	relayID          string
	evidenceVersions []uint32
	bits             uint32
	profile          uint32
}

func (s *relayStream) Send(batch *data.PacketBatch) error {
	if err := packetwire.ValidateBatchLinkTypes(batch, s.RawLinkTypeBits()); err != nil {
		return err
	}
	if err := packetwire.ValidateBatchPacketViews(batch, s.profile); err != nil {
		return err
	}
	if err := learnedwire.ValidateBatchEvidence(batch, s.evidenceVersions); err != nil {
		return err
	}
	return s.RelayDataService_StreamRelayPacketsClient.Send(&data.RelayPacketMessage{RelayId: s.relayID, ProtocolVersion: 1, Batch: batch})
}

func openRelayStream(ctx context.Context, conn *grpc.ClientConn, relayID string, registered ...uint32) (upstreamStream, error) {
	limit := packetwire.LegacyLinkTypeBits
	if len(registered) > 0 {
		limit = registered[0]
	}
	var profileLimit uint32
	if len(registered) > 1 {
		profileLimit = registered[1]
	}
	stream, err := data.NewRelayDataServiceClient(conn).StreamRelayPackets(ctx)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			if closeErr := stream.CloseSend(); closeErr != nil {
				logger.Error("Close rejected relay stream", "error", closeErr)
			}
		}
	}()
	if err := stream.Send(&data.RelayPacketMessage{RelayId: relayID, ProtocolVersion: 1, LearnedEvidenceVersions: []uint32{learnedwire.EvidenceVersion}, RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile}); err != nil {
		return nil, fmt.Errorf("send relay open: %w", err)
	}
	ack, err := stream.Recv()
	if err != nil {
		return nil, fmt.Errorf("relay open rejected: %w", err)
	}
	if ack.GetOfflineTcpOriginalsVersion() != 0 {
		return nil, fmt.Errorf("ordinary relay readiness: %w", packetwire.ErrOfflineTCPOriginalsUnsupported)
	}
	if ack.GetLiveTcpOriginalsVersion() != 0 {
		return nil, fmt.Errorf("ordinary relay readiness: %w", packetwire.ErrLiveTCPOriginalsUnsupported)
	}
	bits, err := packetwire.ValidateLinkTypeSelection(limit, ack.GetRawLinkTypeBits())
	if err != nil {
		return nil, err
	}
	profile, err := packetwire.ValidatePacketViewSelection(profileLimit, ack.GetPacketViewProfile())
	if err != nil {
		return nil, err
	}
	if ack == nil || ack.Error != "" || ack.LiveFragmentOriginalsVersion != 0 || ack.FlowControl < data.FlowControl_FLOW_CONTINUE || ack.FlowControl > data.FlowControl_FLOW_RESUME {
		return nil, fmt.Errorf("invalid relay readiness")
	}
	if ack.GetAckSequence() != 0 {
		return nil, fmt.Errorf("relay open returned unexpected acknowledgment %d", ack.GetAckSequence())
	}
	if err := streamregistration.Packet.VerifyStream(ctx, stream); err != nil {
		return nil, err
	}
	ready = true
	return &relayStream{RelayDataService_StreamRelayPacketsClient: stream, relayID: relayID, bits: bits, profile: profile, evidenceVersions: learnedwire.AcceptEvidenceVersions(ack.LearnedEvidenceVersions)}, nil
}

func (s *relayStream) LearnedEvidenceVersions() []uint32 {
	return append([]uint32(nil), s.evidenceVersions...)
}

func (s *relayStream) RawLinkTypeBits() uint32 {
	if s.bits == 0 {
		return packetwire.LegacyLinkTypeBits
	}
	return s.bits
}
func (s *relayStream) Recv() (*data.StreamControl, error) {
	control, err := s.RelayDataService_StreamRelayPacketsClient.Recv()
	if err == nil && control.GetOfflineTcpOriginalsVersion() != 0 {
		return nil, fmt.Errorf("ordinary relay control: %w", packetwire.ErrOfflineTCPOriginalsUnsupported)
	}
	if err == nil && control.GetLiveTcpOriginalsVersion() != 0 {
		return nil, fmt.Errorf("ordinary relay control: %w", packetwire.ErrLiveTCPOriginalsUnsupported)
	}
	if err == nil && (control == nil || control.RawLinkTypeBits != 0 || control.PacketViewProfile != 0 || control.LiveFragmentOriginalsVersion != 0) {
		return nil, fmt.Errorf("relay raw link-type negotiation changed after readiness")
	}
	return control, err
}

func (s *relayStream) PacketViewProfile() uint32 { return s.profile }

func relayOpenError(attempt context.Context, err error) error {
	if attempt.Err() != nil {
		return attempt.Err()
	}
	return err
}
