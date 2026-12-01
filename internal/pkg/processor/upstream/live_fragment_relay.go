package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/constants"
	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// LiveFragmentRelay carries a single live original profile and is bound to one
// origin and upstream registration.
type LiveFragmentRelay interface {
	Send(*data.PacketBatch) error
	Recv() (*data.StreamControl, error)
	CloseSend() error
	RouteDone() <-chan struct{}
	RawLinkTypeBits() uint32
}

type liveRelayProfile uint8

const (
	liveRelayFragments liveRelayProfile = iota
	liveRelayTCP
)

func (profile liveRelayProfile) unsupported() error {
	if profile == liveRelayTCP {
		return packetwire.ErrLiveTCPOriginalsUnsupported
	}
	return packetwire.ErrLiveFragmentOriginalsUnsupported
}

func (g *connection) supportsLiveRelay(profile liveRelayProfile, version uint32) bool {
	if len(g.packetStreamGeneration) != streamregistration.GenerationSize {
		return false
	}
	if profile == liveRelayTCP {
		return g.registrationBestEffortLiveTCPOriginals == packetwire.LiveTCPOriginalsVersion &&
			(version == packetwire.LiveTCPOriginalsVersion || version == packetwire.LiveTCPFragmentOriginalsVersion && g.registrationBestEffortLiveTCPV2)
	}
	return version == packetwire.LiveFragmentOriginalsVersion && g.registrationBestEffortLiveFragments == version
}

// SupportsBestEffortLiveTCPOriginals reports whether the committed upstream
// registration can open an origin-scoped live TCP SIP original relay stream.
func (m *Manager) SupportsBestEffortLiveTCPOriginals() bool {
	return m.SupportsBestEffortLiveTCPOriginalsVersion(packetwire.LiveTCPOriginalsVersion)
}

// SupportsBestEffortLiveTCPOriginalsVersion checks the exact live capability
// selected on the current authenticated upstream registration.
func (m *Manager) SupportsBestEffortLiveTCPOriginalsVersion(version uint32) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	generation := m.generation
	return m.conn != nil && generation != nil && generation.accepting.Load() && generation.ctx.Err() == nil && generation.supportsLiveRelay(liveRelayTCP, version)
}

// OpenLiveFragmentRelay confirms the live fragment contract on the
// currently committed route before returning a stream that can send payloads.
func (m *Manager) OpenLiveFragmentRelay(ctx context.Context, origin string) (LiveFragmentRelay, error) {
	return m.openLiveOriginalsRelay(ctx, origin, liveRelayFragments, packetwire.LiveFragmentOriginalsVersion)
}

// OpenLiveTCPRelay confirms the independent live TCP SIP original contract
// on the currently committed route before allowing payloads.
func (m *Manager) OpenLiveTCPRelay(ctx context.Context, origin string) (LiveFragmentRelay, error) {
	return m.OpenLiveTCPRelayForVersion(ctx, origin, packetwire.LiveTCPOriginalsVersion)
}

// OpenLiveTCPRelayForVersion confirms the exact origin-scoped live TCP
// originals version selected for the route before accepting payloads.
func (m *Manager) OpenLiveTCPRelayForVersion(ctx context.Context, origin string, version uint32) (LiveFragmentRelay, error) {
	return m.openLiveOriginalsRelay(ctx, origin, liveRelayTCP, version)
}

func (m *Manager) openLiveOriginalsRelay(ctx context.Context, origin string, profile liveRelayProfile, version uint32) (LiveFragmentRelay, error) {
	if origin == "" || len(origin) > observationscope.MaxIdentifierBytes || !utf8.ValidString(origin) || strings.ContainsRune(origin, 0) {
		return nil, errors.New("invalid live packet relay origin")
	}
	if err := m.validateTransport(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	conn, generation := m.conn, m.generation
	if conn == nil || generation == nil || !generation.accepting.Load() || generation.ctx.Err() != nil {
		m.mu.Unlock()
		return nil, status.Error(codes.Unavailable, "upstream route unavailable")
	}
	if !generation.supportsLiveRelay(profile, version) {
		m.mu.Unlock()
		return nil, profile.unsupported()
	}
	generation.wg.Add(1)
	m.mu.Unlock()

	streamCtx, cancel := context.WithCancel(streamregistration.Packet.WithGeneration(ctx, generation.packetStreamGeneration))
	stopGeneration := context.AfterFunc(generation.ctx, cancel)
	attempt, cancelAttempt := context.WithTimeout(streamCtx, m.config.Failover.AttemptTimeout)
	defer cancelAttempt()
	stopAttempt := context.AfterFunc(attempt, cancel)
	defer stopAttempt()
	cleanup := func() {
		stopGeneration()
		cancel()
		generation.wg.Done()
	}

	stream, err := data.NewRelayDataServiceClient(conn).StreamRelayPackets(streamCtx, grpc.MaxCallSendMsgSize(constants.MaxGRPCMessageSize))
	if err != nil {
		err = relayOpenError(attempt, err)
		cleanup()
		return nil, err
	}
	ready := false
	defer func() {
		if !ready {
			cancel()
			if closeErr := stream.CloseSend(); closeErr != nil {
				logger.Error("Close rejected live packet relay stream", "error", closeErr)
			}
			cleanup()
		}
	}()

	offer := &data.RelayPacketMessage{
		RelayId: m.config.ProcessorID, ProtocolVersion: 1, RawLinkTypeBits: generation.registrationBits,
		PacketViewProfile: packetwire.OriginalPacketViewProfile,
	}
	if profile == liveRelayTCP {
		offer.LiveTcpOriginalsVersion, offer.LiveTcpOrigin = version, origin
	} else {
		offer.LiveFragmentOriginalsVersion, offer.LiveFragmentOrigin = version, origin
	}
	sendErr := stream.Send(offer)
	if sendErr != nil && !errors.Is(sendErr, io.EOF) {
		return nil, relayOpenError(attempt, fmt.Errorf("send live packet relay open: %w", sendErr))
	}
	ack, err := stream.Recv()
	if err != nil {
		return nil, relayOpenError(attempt, fmt.Errorf("live packet relay open rejected: %w", err))
	}
	if sendErr != nil {
		return nil, relayOpenError(attempt, fmt.Errorf("send live packet relay open: %w", sendErr))
	}
	if !liveRelayControlShape(ack) || ack.AckSequence != 0 || ack.Error != "" || ack.PacketViewProfile != offer.PacketViewProfile ||
		ack.LiveFragmentOriginalsVersion != offer.LiveFragmentOriginalsVersion || ack.LiveTcpOriginalsVersion != offer.LiveTcpOriginalsVersion {
		return nil, profile.unsupported()
	}
	bits, err := packetwire.ValidateLinkTypeSelection(offer.RawLinkTypeBits, ack.RawLinkTypeBits)
	if err != nil {
		return nil, err
	}
	if err := streamregistration.Packet.VerifyStream(streamCtx, stream); err != nil {
		return nil, relayOpenError(attempt, err)
	}
	if !stopAttempt() || attempt.Err() != nil || streamCtx.Err() != nil || generation.ctx.Err() != nil || !generation.accepting.Load() {
		return nil, relayOpenError(attempt, context.Canceled)
	}
	ready = true
	relay := &liveFragmentRelay{
		stream: stream, manager: m, origin: origin, relayID: m.config.ProcessorID, bits: bits, profile: profile, version: version,
		generationDone: generation.ctx.Done(),
		routeDone:      make(chan struct{}), controls: make(chan *data.StreamControl, 1), cancel: cancel, cleanup: cleanup,
	}
	go relay.receiveControls(streamCtx)
	return relay, nil
}

type liveFragmentRelay struct {
	stream         data.RelayDataService_StreamRelayPacketsClient
	manager        *Manager
	origin         string
	relayID        string
	bits           uint32
	profile        liveRelayProfile
	version        uint32
	generationDone <-chan struct{}
	routeDone      chan struct{}
	controls       chan *data.StreamControl
	cancel         context.CancelFunc
	cleanup        func()
	// receiveErr is published when routeDone closes.
	receiveErr error

	sendMu   sync.Mutex
	closed   bool
	closeErr error
}

func (s *liveFragmentRelay) RouteDone() <-chan struct{} { return s.routeDone }
func (s *liveFragmentRelay) RawLinkTypeBits() uint32    { return s.bits }

func (s *liveFragmentRelay) Send(batch *data.PacketBatch) error {
	if batch.GetHunterId() != s.origin {
		return errors.New("live packet relay batch has a different origin")
	}
	if len(batch.LearnedEvidenceVersions) != 0 {
		return s.profile.unsupported()
	}
	if err := packetwire.ValidateBatchLinkTypes(batch, s.bits); err != nil {
		return err
	}
	var err error
	if s.profile == liveRelayTCP {
		if batch.Sequence == 0 || batch.MonitorEventAnalysis != data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_UNSPECIFIED {
			return packetwire.ErrLiveTCPOriginalsUnsupported
		}
		err = packetwire.ValidateBatchWithLiveTCPOriginalsForVersion(batch, packetwire.OriginalPacketViewProfile, s.version)
	} else {
		err = packetwire.ValidateBatchWithLiveFragmentOriginals(batch, packetwire.OriginalPacketViewProfile)
	}
	if err != nil {
		return err
	}
	for _, packet := range batch.Packets {
		if packet.LearnedCaptureEvidence != nil || len(packet.CaptureSelectionProof) != 0 {
			return s.profile.unsupported()
		}
	}
	message := &data.RelayPacketMessage{RelayId: s.relayID, ProtocolVersion: 1, Batch: batch}
	if proto.Size(message) > constants.MaxGRPCMessageSize {
		return errors.New("live packet relay envelope exceeds the gRPC message limit")
	}

	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	if s.closed {
		return errors.New("live packet relay is closed")
	}
	if err := s.terminalError(); err != nil {
		return err
	}
	select {
	case <-s.generationDone:
		return status.Error(codes.Unavailable, "upstream route retired")
	default:
	}
	if err := s.manager.validateTransport(); err != nil {
		return err
	}
	if err := s.stream.Send(message); err != nil {
		if terminalErr := s.terminalError(); terminalErr != nil {
			return terminalErr
		}
		return err
	}
	s.manager.recordPacketHandoff(uint64(len(batch.Packets)))
	return nil
}

func (s *liveFragmentRelay) Recv() (*data.StreamControl, error) {
	if control, ok := <-s.controls; ok {
		return control, nil
	}
	<-s.routeDone
	return nil, s.receiveErr
}

func (s *liveFragmentRelay) terminalError() error {
	select {
	case <-s.routeDone:
		return s.receiveErr
	default:
		return nil
	}
}

func (s *liveFragmentRelay) receiveControls(ctx context.Context) {
	defer s.cancel()
	defer close(s.routeDone)
	defer close(s.controls)
	for {
		control, err := s.stream.Recv()
		if err != nil {
			s.receiveErr = err
			return
		}
		if !liveRelayControlShape(control) || control.RawLinkTypeBits != 0 || control.PacketViewProfile != 0 || control.LiveFragmentOriginalsVersion != 0 || control.LiveTcpOriginalsVersion != 0 {
			s.receiveErr = status.Error(codes.FailedPrecondition, "live packet relay negotiation changed after readiness")
			return
		}
		if control.Error != "" {
			s.receiveErr = status.Error(codes.FailedPrecondition, "live packet relay returned an error control")
			return
		}
		select {
		case s.controls <- control:
		case <-ctx.Done():
			s.receiveErr = ctx.Err()
			return
		}
	}
}

func liveRelayControlShape(control *data.StreamControl) bool {
	return control != nil && len(control.ProtoReflect().GetUnknown()) == 0 && len(control.LearnedEvidenceVersions) == 0 && control.OfflineProvenanceVersion == 0 &&
		control.FragmentOriginalsVersion == 0 && control.FragmentViewRecipeVersion == 0 && control.OfflineTcpOriginalsVersion == 0 &&
		control.FlowControl >= data.FlowControl_FLOW_CONTINUE && control.FlowControl <= data.FlowControl_FLOW_RESUME
}

func (s *liveFragmentRelay) CloseSend() error {
	if !s.sendMu.TryLock() {
		// A Send blocked by the transport must be interrupted before CloseSend
		// can take ownership of the writing side of the RPC.
		s.cancel()
		s.sendMu.Lock()
	}
	defer s.sendMu.Unlock()
	if !s.closed {
		s.closed = true
		s.closeErr = s.stream.CloseSend()
		s.cancel()
		<-s.routeDone
		s.cleanup()
	}
	return s.closeErr
}
