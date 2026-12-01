//go:build hunter || all

package connection

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func (c Config) offlineTCPOriginalsVersion() uint32 {
	if c.PreserveFragmentedTCPOriginals && !c.PreserveLiveTCPOriginals {
		return packetwire.OfflineTCPFragmentOriginalsVersion
	}
	if c.PreserveTCPOriginals {
		return packetwire.OfflineTCPOriginalsVersion
	}
	return 0
}

func (m *Manager) hasReadyBestEffortReplay() bool {
	return m.config.BestEffortReplayIdentity != nil && m.hadReadyRegistration.Load()
}

// FinishBestEffortReplayDelivery follows a logical replay pass through any
// payload-only recovery on its existing registration. The caller must first
// join the finite producer. A new capture pass cannot settle an older pass.
func (m *Manager) FinishBestEffortReplayDelivery(ctx context.Context) error {
	if !m.hasReadyBestEffortReplay() {
		return forwarding.ErrDeliveryUnsupported
	}
	generation := m.generation.Load()
	_, identity := m.replayPacketPass()
	if identity == nil {
		return forwarding.ErrDeliveryIncomplete
	}
	var lastSender *forwarding.Manager
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if generation != m.generation.Load() || m.Status().State == "terminal" {
			return forwarding.ErrDeliveryIncomplete
		}
		if m.packetOperationMu.TryLock() {
			pass, currentIdentity := m.replayPacketPass()
			sender := m.GetForwardingManager()
			m.packetOperationMu.Unlock()
			if currentIdentity != nil && *currentIdentity != *identity {
				return errors.Join(forwarding.ErrDeliveryIncomplete, errors.New("best-effort replay capture pass changed"))
			}
			if pass != nil && pass.ctx.Err() == nil && currentIdentity != nil && sender != nil && sender != lastSender {
				lastSender = sender
				err := sender.FinishReplayDelivery(ctx)
				if cause := sender.ReplayDeliveryError(); cause != nil {
					return errors.Join(err, cause)
				}
				if err == nil && m.currentPacketPass(pass) {
					return nil
				}
				if err != nil && !errors.Is(err, forwarding.ErrDeliveryIncomplete) {
					return err
				}
			}
		}
		if lastSender != nil {
			if err := lastSender.ReplayDeliveryError(); err != nil {
				return err
			}
		}
		if m.setupFenced() {
			return forwarding.ErrDeliveryIncomplete
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (m *Manager) replayPacketPass() (*packetPass, *packetwire.BestEffortReplayIdentity) {
	m.packetMu.Lock()
	defer m.packetMu.Unlock()
	if m.packetPass == nil {
		return nil, nil
	}
	return m.packetPass, m.packetPass.replayIdentity
}

func (m *Manager) packetStreamProbe(pinned *packetwire.BestEffortReplayIdentity) (*data.PacketBatch, *packetwire.BestEffortReplayIdentity, error) {
	if m.config.BestEffortReplayIdentity == nil {
		probe := &data.PacketBatch{HunterId: m.config.HunterID}
		if !m.config.PreserveLiveFragmentOriginals && !m.config.PreserveLiveTCPOriginals {
			probe.LearnedEvidenceVersions = []uint32{learnedwire.EvidenceVersion}
		}
		if m.registration.GetPacketStreamRegistrationVersion() == 0 {
			probe.TimestampNs = time.Now().UnixNano()
		}
		return probe, nil, nil
	}
	if m.config.OpenPacketStream != nil || m.registration.GetOfflineProvenanceVersion() != packetwire.OfflineProvenanceVersion || m.registration.GetPacketViewProfile() != packetwire.OriginalPacketViewProfile {
		return nil, nil, fmt.Errorf("best-effort replay stream open: %w", packetwire.ErrOfflineProvenanceUnsupported)
	}
	if pinned == nil {
		id, err := m.config.BestEffortReplayIdentity()
		if err != nil {
			return nil, nil, fmt.Errorf("prepare best-effort replay stream identity: %w", err)
		}
		pinned = &id
	}
	probe, err := pinned.OpenBatch(m.config.HunterID)
	if err != nil {
		return nil, nil, err
	}
	return probe, pinned, nil
}

// bestEffortReplayStream preserves per-stream negotiation and puts the pass
// labels on the outgoing message without mutating the owned packet batch.
type bestEffortReplayStream struct {
	*learnedwire.PacketStream
	fragmentOriginalsVersion   uint32
	fragmentViewRecipeVersion  uint32
	offlineTCPOriginalsVersion uint32
	hunterID                   string
	identity                   packetwire.BestEffortReplayIdentity
	rpcCtx                     context.Context
	abort                      context.CancelFunc
	recvDone                   chan struct{}

	mu                  sync.Mutex
	finishStarted       bool
	recvErr             error
	recvCanceledLocally bool
	gracefulEOF         bool
	offered             uint64 // highest sequence handed to the underlying RPC
	acknowledged        uint64 // highest offered frontier confirmed by this RPC
}

func (s *bestEffortReplayStream) FragmentOriginalsVersion() uint32 { return s.fragmentOriginalsVersion }

func (s *bestEffortReplayStream) FragmentViewRecipeVersion() uint32 {
	return s.fragmentViewRecipeVersion
}

func (s *bestEffortReplayStream) OfflineTCPOriginalsVersion() uint32 {
	return s.offlineTCPOriginalsVersion
}

func (*bestEffortReplayStream) OfflineProvenanceVersion() uint32 {
	return packetwire.OfflineProvenanceVersion
}

func (s *bestEffortReplayStream) Send(batch *data.PacketBatch) error {
	return s.SendReplayBatch(batch, nil)
}

// SendReplayBatch admits pacing only at the exact underlying RPC attempt.
func (s *bestEffortReplayStream) SendReplayBatch(batch *data.PacketBatch, admit func()) error {
	if batch == nil || len(batch.ProtoReflect().GetUnknown()) != 0 || batch.ProducerSessionId != "" && batch.ProducerSessionId != s.identity.ProducerSessionID || batch.CaptureEpoch != "" && batch.CaptureEpoch != s.identity.CaptureEpoch {
		return errors.New("invalid best-effort replay packet batch lineage")
	}
	wire := &data.PacketBatch{
		HunterId: batch.HunterId, ProducerSessionId: s.identity.ProducerSessionID, CaptureEpoch: s.identity.CaptureEpoch,
		Sequence: batch.Sequence, TimestampNs: batch.TimestampNs, Packets: batch.Packets, Stats: batch.Stats, SignedCapturePolicy: batch.SignedCapturePolicy,
		MonitorEventAnalysis: batch.MonitorEventAnalysis, LearnedEvidenceVersions: batch.LearnedEvidenceVersions,
	}
	if err := s.identity.ValidateBatch(s.hunterID, wire); err != nil {
		return err
	}
	if err := packetwire.ValidateBatchLinkTypes(wire, s.RawLinkTypeBits()); err != nil {
		return err
	}
	if s.offlineTCPOriginalsVersion != 0 {
		if err := packetwire.ValidateBatchWithOfflineTCPOriginalsForVersion(wire, s.PacketViewProfile(), s.offlineTCPOriginalsVersion); err != nil {
			return err
		}
	} else if s.fragmentOriginalsVersion == packetwire.FragmentOriginalsVersion {
		if err := packetwire.ValidateBatchWithOfflineFragmentViews(wire, s.PacketViewProfile(), s.fragmentViewRecipeVersion); err != nil {
			return err
		}
	} else if err := packetwire.ValidateBatchRepresentations(wire, s.PacketViewProfile(), s.OfflineProvenanceVersion()); err != nil {
		return err
	}
	if err := learnedwire.ValidateBatchEvidence(wire, nil); err != nil {
		return err
	}
	s.mu.Lock()
	if s.finishStarted {
		s.mu.Unlock()
		return errors.New("best-effort replay stream already finishing")
	}
	if s.recvErr != nil || s.rpcCtx.Err() != nil {
		s.mu.Unlock()
		return forwarding.ErrReplayTransportRetired
	}
	if wire.Sequence <= s.offered {
		s.mu.Unlock()
		return errors.New("best-effort replay sequence did not increase on this stream")
	}
	// Register the attempt before Send so the receiver may confirm it even
	// before the local Send returns. A failed Send remains uncertain.
	s.offered = wire.Sequence
	s.mu.Unlock()
	if admit != nil {
		admit()
	}
	return s.DataService_StreamPacketsClient.Send(wire)
}

func (s *bestEffortReplayStream) Recv() (*data.StreamControl, error) {
	control, err := s.PacketStream.Recv()
	if err == nil {
		err = validatePacketControl(control)
	}
	if err == nil {
		err = validateBestEffortReplayControl(control)
	}
	if err == nil && control.GetOfflineTcpOriginalsVersion() != 0 {
		err = fmt.Errorf("best-effort replay control changed TCP originals after readiness: %w", packetwire.ErrOfflineTCPOriginalsUnsupported)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil && control.AckSequence != 0 {
		ack := control.AckSequence
		switch {
		case ack > s.offered || ack < s.acknowledged:
			err = errors.New("best-effort replay acknowledgement is outside the offered frontier")
		case ack == s.offered:
			// Only a known offered high-water can settle the accepted prefix.
			// Earlier batches can be acknowledged while a later Send is live.
			s.acknowledged = ack
		}
	}
	if err != nil {
		if s.recvErr == nil {
			s.recvErr = err
			s.recvCanceledLocally = s.rpcCtx.Err() != nil
			s.gracefulEOF = s.finishStarted && errors.Is(err, io.EOF) && !s.recvCanceledLocally
			close(s.recvDone)
		}
		return nil, err
	}
	return control, nil
}

// FinishReplaySend runs on the sole sender after it seals delivery. The sole
// receiver checks the terminal status of this exact RPC.
func (s *bestEffortReplayStream) FinishReplaySend(ctx context.Context) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	if s.finishStarted {
		s.mu.Unlock()
		return errors.New("best-effort replay stream already finishing")
	}
	if s.recvErr != nil || s.rpcCtx.Err() != nil {
		s.mu.Unlock()
		return forwarding.ErrReplayTransportRetired
	}
	s.finishStarted = true
	s.mu.Unlock()
	stop := context.AfterFunc(ctx, s.abort)
	defer stop()
	defer func() {
		if err != nil {
			s.abort()
		}
	}()
	if err := s.PacketStream.CloseSend(); err != nil {
		return fmt.Errorf("send best-effort replay EOF: %w", err)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.rpcCtx.Done():
		return s.rpcCtx.Err()
	case <-s.recvDone:
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.rpcCtx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.gracefulEOF {
		return fmt.Errorf("confirm best-effort replay EOF: %w", s.recvErr)
	}
	return nil
}

// CloseSend is ordinary sender teardown. Cancel the RPC unless its owner has
// already attempted the deliberate half-close used to finish replay.
func (s *bestEffortReplayStream) CloseSend() error {
	s.mu.Lock()
	finishing := s.finishStarted
	uncertain := !s.gracefulEOF && s.offered != s.acknowledged
	s.mu.Unlock()
	if !finishing {
		s.abort()
	}
	if uncertain {
		return errors.New("best-effort replay stream closed with unacknowledged packet batches")
	}
	return nil
}

func (s *bestEffortReplayStream) replayEOFConfirmed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gracefulEOF && s.rpcCtx.Err() == nil
}

func (s *bestEffortReplayStream) replayRetryError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.recvErr == nil || retryablePacketTransport(s.recvErr) {
		return nil
	}
	if s.recvCanceledLocally && (errors.Is(s.recvErr, context.Canceled) || status.Code(s.recvErr) == codes.Canceled) {
		return nil // Local cleanup of this exact RPC may supply its terminal receive error.
	}
	return s.recvErr
}

func validateBestEffortReplayControl(control *data.StreamControl) error {
	if control.LiveFragmentOriginalsVersion != 0 || control.LiveTcpOriginalsVersion != 0 || len(control.LearnedEvidenceVersions) != 0 || len(control.ProtoReflect().GetUnknown()) != 0 {
		return errors.New("best-effort replay control contains unnegotiated fields")
	}
	return nil
}
