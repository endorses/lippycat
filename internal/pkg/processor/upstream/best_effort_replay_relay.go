package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/filterpolicy"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// ReplayRelayRoute identifies one committed registration. Its zero value is
// an unpinned route. Remembering a route retains only the generation marker.
type ReplayRelayRoute struct{ marker *byte }

// BestEffortReplayRelay transports one finite replay on a pinned route. The
// caller owns the control reader and may keep reading after closing its send side.
type BestEffortReplayRelay interface {
	Send(*data.PacketBatch) error
	Recv() (*data.StreamControl, error)
	CloseSend() error
	Close() error
	Route() ReplayRelayRoute
	RouteDone() <-chan struct{}
}

// SupportsOfflineTCPOriginals reports whether the committed upstream
// registration can open a dedicated finite TCP SIP original replay stream.
func (m *Manager) SupportsOfflineTCPOriginals() bool {
	return m.SupportsOfflineTCPOriginalsVersion(packetwire.OfflineTCPOriginalsVersion)
}

// SupportsOfflineTCPOriginalsVersion checks the exact finite best-effort
// capability selected on the current authenticated upstream registration.
func (m *Manager) SupportsOfflineTCPOriginalsVersion(version uint32) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	generation := m.generation
	return m.conn != nil && generation != nil && generation.accepting.Load() && generation.ctx.Err() == nil &&
		generation.supportsOfflineTCPOriginalsVersion(version)
}

func (c *connection) supportsOfflineTCPOriginalsVersion(version uint32) bool {
	if c.registrationOfflineTCPOriginals != packetwire.OfflineTCPOriginalsVersion {
		return false
	}
	return version == packetwire.OfflineTCPOriginalsVersion || version == packetwire.OfflineTCPFragmentOriginalsVersion && c.registrationBestEffortOfflineTCPV2
}

// OpenBestEffortReplayRelay confirms the file replay contract before returning
// a payload-capable stream. A nonzero pin can only reopen its original route.
func (m *Manager) OpenBestEffortReplayRelay(ctx context.Context, open *data.BestEffortReplayRelayOpen, pin ReplayRelayRoute) (BestEffortReplayRelay, *data.StreamControl, error) {
	id, err := packetwire.ValidateBestEffortReplayRelayOpen(open)
	if err != nil {
		return nil, nil, status.Error(codes.InvalidArgument, err.Error())
	}
	fragments, recipe := open.FragmentOriginalsVersion, open.FragmentViewRecipeVersion
	tcpOriginals := open.OfflineTcpOriginalsVersion
	if err := m.validateTransport(); err != nil {
		return nil, nil, err
	}

	m.mu.Lock()
	conn, generation := m.conn, m.generation
	if conn == nil || generation == nil || !generation.accepting.Load() || generation.ctx.Err() != nil {
		m.mu.Unlock()
		return nil, nil, status.Error(codes.Unavailable, "upstream replay route unavailable")
	}
	if pin.marker != nil && pin != generation.replayRelayRoute {
		m.mu.Unlock()
		return nil, nil, status.Error(codes.FailedPrecondition, "upstream replay route changed")
	}
	if generation.replayRelayRoute.marker == nil || len(generation.packetStreamGeneration) != streamregistration.GenerationSize {
		m.mu.Unlock()
		return nil, nil, status.Error(codes.FailedPrecondition, "upstream replay route has no finite replay capability")
	}
	if tcpOriginals != 0 && !generation.supportsOfflineTCPOriginalsVersion(tcpOriginals) {
		m.mu.Unlock()
		return nil, nil, status.Error(codes.FailedPrecondition, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
	}
	generation.wg.Add(1)
	m.mu.Unlock()

	streamCtx, cancel := context.WithCancel(streamregistration.Packet.WithGeneration(ctx, generation.packetStreamGeneration))
	stopGeneration := context.AfterFunc(generation.ctx, cancel)
	attempt, cancelAttempt := context.WithTimeout(streamCtx, m.config.Failover.AttemptTimeout)
	defer cancelAttempt()
	stopAttempt := context.AfterFunc(attempt, cancel)
	defer stopAttempt()
	release := func() {
		stopGeneration()
		generation.wg.Done()
	}

	stream, err := data.NewRelayDataServiceClient(conn).StreamRelayPackets(streamCtx, grpc.MaxCallSendMsgSize(constants.MaxGRPCMessageSize))
	if err != nil {
		err = relayOpenError(attempt, err)
		cancel()
		release()
		return nil, nil, err
	}
	ready := false
	defer func() {
		if !ready {
			cancel()
			if closeErr := stream.CloseSend(); closeErr != nil {
				logger.Error("Close rejected best-effort replay relay stream", "error", closeErr)
			}
			release()
		}
	}()

	offer := &data.RelayPacketMessage{
		RelayId: m.config.ProcessorID, ProtocolVersion: 1, RawLinkTypeBits: generation.registrationBits,
		PacketViewProfile: packetwire.OriginalPacketViewProfile, BestEffortReplayOpen: open,
	}
	sendErr := stream.Send(offer)
	if sendErr != nil && !errors.Is(sendErr, io.EOF) {
		return nil, nil, relayOpenError(attempt, fmt.Errorf("send best-effort replay relay open: %w", sendErr))
	}
	ack, err := stream.Recv()
	if err != nil {
		return nil, nil, relayOpenError(attempt, fmt.Errorf("best-effort replay relay open rejected: %w", err))
	}
	if sendErr != nil {
		return nil, nil, relayOpenError(attempt, fmt.Errorf("send best-effort replay relay open: %w", sendErr))
	}
	if !replayRelayControlShape(ack) || ack.AckSequence != 0 || ack.PacketViewProfile != offer.PacketViewProfile || ack.OfflineProvenanceVersion != open.OfflineProvenanceVersion || ack.FragmentOriginalsVersion != fragments || ack.FragmentViewRecipeVersion != recipe || ack.OfflineTcpOriginalsVersion != tcpOriginals {
		return nil, nil, status.Error(codes.FailedPrecondition, "upstream replay route did not confirm the selected file representation")
	}
	bits, err := packetwire.ValidateLinkTypeSelection(offer.RawLinkTypeBits, ack.RawLinkTypeBits)
	if err != nil {
		return nil, nil, err
	}
	if err := streamregistration.Packet.VerifyStream(streamCtx, stream); err != nil {
		return nil, nil, relayOpenError(attempt, err)
	}
	if !stopAttempt() || attempt.Err() != nil || streamCtx.Err() != nil || generation.ctx.Err() != nil {
		return nil, nil, relayOpenError(attempt, context.Canceled)
	}
	ready = true
	return &bestEffortReplayRelay{
		stream: stream, manager: m, relayID: m.config.ProcessorID, origin: open.Origin, identity: id,
		bits: bits, fragments: fragments, recipe: recipe, tcpOriginals: tcpOriginals, route: generation.replayRelayRoute,
		routeDone: generation.ctx.Done(), cancel: cancel, release: release,
	}, ack, nil
}

type bestEffortReplayRelay struct {
	stream       data.RelayDataService_StreamRelayPacketsClient
	manager      *Manager
	relayID      string
	origin       string
	identity     packetwire.BestEffortReplayIdentity
	bits         uint32
	fragments    uint32
	recipe       uint32
	tcpOriginals uint32
	route        ReplayRelayRoute
	routeDone    <-chan struct{}
	cancel       context.CancelFunc
	release      func()

	sendMu     sync.Mutex
	recvMu     sync.Mutex
	cleanup    sync.Once
	cleanupErr error
	sendClosed bool
	closeErr   error
}

func (s *bestEffortReplayRelay) Route() ReplayRelayRoute    { return s.route }
func (s *bestEffortReplayRelay) RouteDone() <-chan struct{} { return s.routeDone }

func (s *bestEffortReplayRelay) Send(batch *data.PacketBatch) error {
	if err := s.identity.ValidateBatch(s.origin, batch); err != nil {
		return err
	}
	if err := packetwire.ValidateBatchLinkTypes(batch, s.bits); err != nil {
		return err
	}
	if s.bits == packetwire.LegacyLinkTypeBits {
		for _, packet := range batch.Packets {
			if packet.OfflineProvenance.OriginalLinkType > 255 {
				return fmt.Errorf("%w: original file link type %d", packetwire.ErrWideLinkTypeUnsupported, packet.OfflineProvenance.OriginalLinkType)
			}
		}
	}
	if s.tcpOriginals != 0 {
		if signed := batch.GetSignedCapturePolicy(); len(signed) != 0 {
			policy, err := filterpolicy.DecodeSignedSnapshot(signed)
			if err != nil || policy.GetSnapshot().GetOwnerKind() == "li" {
				return packetwire.ErrOfflineTCPOriginalsUnsupported
			}
		}
		if err := packetwire.ValidateBatchWithOfflineTCPOriginalsForVersion(batch, packetwire.OriginalPacketViewProfile, s.tcpOriginals); err != nil {
			return err
		}
	} else if s.fragments == packetwire.FragmentOriginalsVersion {
		if err := packetwire.ValidateBatchWithOfflineFragmentViews(batch, packetwire.OriginalPacketViewProfile, s.recipe); err != nil {
			return err
		}
	} else if err := packetwire.ValidateBatchRepresentations(batch, packetwire.OriginalPacketViewProfile, packetwire.OfflineProvenanceVersion); err != nil {
		return err
	}
	if err := learnedwire.ValidateBatchEvidence(batch, nil); err != nil {
		return err
	}
	message := &data.RelayPacketMessage{RelayId: s.relayID, ProtocolVersion: 1, Batch: batch}
	if proto.Size(message) > constants.MaxGRPCMessageSize {
		return status.Error(codes.ResourceExhausted, "best-effort replay relay envelope exceeds the gRPC message limit")
	}

	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if s.sendClosed {
		return status.Error(codes.FailedPrecondition, "best-effort replay relay has closed its send side")
	}
	select {
	case <-s.routeDone:
		return status.Error(codes.Unavailable, "upstream replay route retired")
	default:
	}
	if err := s.manager.validateTransport(); err != nil {
		return err
	}
	if err := s.stream.Send(message); err != nil {
		return err
	}
	s.manager.recordPacketHandoff(uint64(len(batch.Packets)))
	return nil
}

func (s *bestEffortReplayRelay) Recv() (*data.StreamControl, error) {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	control, err := s.stream.Recv()
	if err != nil {
		return nil, err
	}
	if !replayRelayControlShape(control) || control.RawLinkTypeBits != 0 || control.PacketViewProfile != 0 || control.OfflineProvenanceVersion != 0 || control.FragmentOriginalsVersion != 0 || control.FragmentViewRecipeVersion != 0 || control.OfflineTcpOriginalsVersion != 0 {
		return nil, status.Error(codes.FailedPrecondition, "upstream replay relay control changed the selected representation or reported an error")
	}
	return control, nil
}

func replayRelayControlShape(control *data.StreamControl) bool {
	return control != nil && len(control.ProtoReflect().GetUnknown()) == 0 && len(control.LearnedEvidenceVersions) == 0 && control.Error == "" && control.LiveFragmentOriginalsVersion == 0 &&
		control.LiveTcpOriginalsVersion == 0 && control.FlowControl >= data.FlowControl_FLOW_CONTINUE && control.FlowControl <= data.FlowControl_FLOW_RESUME
}

func (s *bestEffortReplayRelay) CloseSend() error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if !s.sendClosed {
		s.sendClosed = true
		s.closeErr = s.stream.CloseSend()
	}
	return s.closeErr
}

func (s *bestEffortReplayRelay) Close() error {
	s.cleanup.Do(func() {
		s.cancel()
		s.cleanupErr = s.CloseSend()
		s.recvMu.Lock()
		s.recvMu.Unlock()
		s.release()
	})
	return s.cleanupErr
}
