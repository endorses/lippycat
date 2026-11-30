//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/batchreport"
	"github.com/endorses/lippycat/internal/pkg/constants"
	learnedwire "github.com/endorses/lippycat/internal/pkg/learnedrules/wire"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// bestEffortReplayReceiver retains one volatile file pass per source. A single
// stream can borrow each pass. Release of that lease transfers the accepted
// sequence and analysis owner to a successor using the same verified peer.
type bestEffortReplayReceiver struct {
	mu     sync.Mutex
	passes map[string]*bestEffortReplayPass
	closed bool
}

type bestEffortReplayPass struct {
	identity, previous        packetwire.BestEffortReplayIdentity
	peer                      [sha256.Size]byte
	fragmentOriginalsVersion  uint32
	fragmentViewRecipeVersion uint32
	attached                  bool // lease and retirement channels are protected by the receiver mutex
	retired                   <-chan struct{}
	released                  chan struct{}
	last                      uint64
	physicalEpoch             string
	capture                   *preparedCallCapture
	sealed, finished          bool
	failed                    bool
}

// replayAdmission pins short local changes to the registration that selected
// the pass. Its exclusive lease then owns any admitted output through completion.
type replayAdmission func(func() error) error

func (p *Processor) replayAdmission(ctx context.Context, hunterID string, contract *hunter.PacketStreamContract) replayAdmission {
	return func(apply func() error) error {
		return replayRegistrationError(ctx, p.hunterManager.WithPacketStreamRegistration(ctx, hunterID, contract, apply))
	}
}

func replayRegistrationError(ctx context.Context, err error) error {
	if errors.Is(err, hunter.ErrPacketStreamRegistration) {
		return packetRegistrationRetired(ctx)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return status.FromContextError(err).Err()
	}
	return err
}

func (p *Processor) attachBestEffortReplay(ctx context.Context, hunterID string, id packetwire.BestEffortReplayIdentity, certificate [sha256.Size]byte, contract *hunter.PacketStreamContract, admit replayAdmission) (*bestEffortReplayPass, error) {
	retired := contract.Retired()
	owners := &p.bestEffortReplay
	owners.mu.Lock()
	defer owners.mu.Unlock()
	limit := p.config.MaxHunters
	if limit <= 0 {
		limit = constants.DefaultMaxHunters
	}
	for {
		if err := owners.admissionErrorLocked(ctx); err != nil {
			return nil, err
		}
		select {
		case <-retired:
			return nil, packetRegistrationRetired(ctx)
		default:
		}
		previous := owners.passes[hunterID]
		if previous != nil {
			if previous.attached {
				// A just-published successor may arrive before the old handler
				// has observed retirement. Wait for its exact lease to detach.
				select {
				case <-previous.retired:
					released := previous.released
					owners.mu.Unlock()
					select {
					case <-released:
					case <-ctx.Done():
					case <-retired:
					}
					owners.mu.Lock()
					continue
				default:
					return nil, status.Error(codes.Aborted, "best-effort replay source already has an active stream")
				}
			}
			if previous.previous == id {
				return nil, status.Error(codes.FailedPrecondition, "best-effort replay pass is retired")
			}
			if previous.identity == id {
				if previous.peer != certificate {
					return nil, status.Error(codes.PermissionDenied, "best-effort replay peer changed")
				}
				if previous.fragmentOriginalsVersion != contract.FragmentOriginalsVersion() || previous.fragmentViewRecipeVersion != contract.FragmentViewRecipeVersion() {
					return nil, status.Error(codes.FailedPrecondition, "best-effort replay physical fragment profile changed")
				}
				if previous.failed {
					return nil, status.Error(codes.FailedPrecondition, "best-effort replay pass did not settle")
				}
				if err := admit(func() error { previous.attachLocked(retired); return nil }); err != nil {
					return nil, err
				}
				return previous, nil
			}
			if !previous.finished && previous.peer != certificate {
				return nil, status.Error(codes.PermissionDenied, "best-effort replay peer changed before retirement")
			}
			// An expressly different pass may join the detached accepted prefix.
			// This transfer does not confirm EOF for the earlier transport.
			if err := owners.finishDetachedLocked(ctx, previous, retired, admit); err != nil {
				return nil, err
			}
			if err := owners.admissionErrorLocked(ctx); err != nil {
				return nil, err
			}
		} else if len(owners.passes) >= limit {
			if err := p.reclaimBestEffortReplaySlotLocked(ctx, retired, admit); err != nil {
				return nil, err
			}
			continue // A concurrent stream may have claimed the source during cleanup.
		}
		pass := &bestEffortReplayPass{identity: id, peer: certificate, fragmentOriginalsVersion: contract.FragmentOriginalsVersion(), fragmentViewRecipeVersion: contract.FragmentViewRecipeVersion()}
		if err := admit(func() error {
			pass.attachLocked(retired)
			if previous != nil {
				pass.previous = previous.identity
			}
			if owners.passes == nil {
				owners.passes = make(map[string]*bestEffortReplayPass)
			}
			owners.passes[hunterID] = pass
			return nil
		}); err != nil {
			return nil, err
		}
		return pass, nil
	}
}

func (r *bestEffortReplayReceiver) admissionErrorLocked(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	if r.closed {
		return status.Error(codes.Unavailable, "best-effort replay admission is closed")
	}
	return nil
}

// finishDetachedLocked pins the old pass while its output joins without the
// receiver lock. It is entered and returns with the lock held.
func (r *bestEffortReplayReceiver) finishDetachedLocked(ctx context.Context, pass *bestEffortReplayPass, retired <-chan struct{}, admit replayAdmission) error {
	if pass.finished {
		return nil
	}
	if err := admit(func() error {
		pass.attachLocked(retired)
		pass.failed, pass.sealed = true, true
		return nil
	}); err != nil {
		return err
	}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		pass.detachLocked()
	}()
	if err := finishBestEffortReplayCapture(ctx, pass); err != nil {
		return replayProcessingStatus(ctx, err)
	}
	return nil
}

func (p *Processor) reclaimBestEffortReplaySlotLocked(ctx context.Context, retired <-chan struct{}, admit replayAdmission) error {
	owners := &p.bestEffortReplay
	for source, pass := range owners.passes {
		if pass.attached {
			continue
		}
		if _, registered := p.hunterManager.Get(source); registered {
			continue
		}
		if err := owners.finishDetachedLocked(ctx, pass, retired, admit); err != nil {
			return err
		}
		if err := owners.admissionErrorLocked(ctx); err != nil {
			return err
		}
		// A returning source may still query the outcome as long as its
		// registration is back before the detached replay is forgotten.
		if _, registered := p.hunterManager.Get(source); !registered {
			return admit(func() error {
				delete(owners.passes, source)
				return nil
			})
		}
		break // The table may have changed while the receiver lock was released.
	}
	return status.Error(codes.ResourceExhausted, "best-effort replay receiver capacity unavailable")
}

func (pass *bestEffortReplayPass) attachLocked(retired <-chan struct{}) {
	pass.attached = true
	pass.retired = retired
	if retired != nil {
		pass.released = make(chan struct{})
	}
}

func (p *Processor) detachBestEffortReplay(pass *bestEffortReplayPass) {
	p.bestEffortReplay.mu.Lock()
	defer p.bestEffortReplay.mu.Unlock()
	pass.detachLocked()
}

func (pass *bestEffortReplayPass) detachLocked() {
	pass.attached = false
	pass.retired = nil
	if pass.released != nil {
		close(pass.released)
		pass.released = nil
	}
}

// Close replay admission before shutdown joins the shared prepared owners.
func (r *bestEffortReplayReceiver) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	clear(r.passes)
}

func (p *Processor) streamBestEffortReplay(stream data.DataService_StreamPacketsServer, hunterID string, contract *hunter.PacketStreamContract, id packetwire.BestEffortReplayIdentity) error {
	ctx := stream.Context()
	remote, ok := peer.FromContext(ctx)
	if !ok || remote == nil {
		return status.Error(codes.Unauthenticated, "best-effort replay peer has no certificate identity")
	}
	security, ok := remote.AuthInfo.(credentials.TLSInfo)
	if !ok || len(security.State.PeerCertificates) == 0 || len(security.State.PeerCertificates[0].Raw) == 0 {
		return status.Error(codes.Unauthenticated, "best-effort replay peer has no certificate identity")
	}
	if p.upstreamManager != nil && !p.upstreamManager.ForwardingEvents() {
		return status.Error(codes.FailedPrecondition, "upstream packet output does not support offline provenance")
	}
	if err := p.checkBestEffortReplayStream(ctx, hunterID, contract); err != nil {
		return err
	}
	admit := p.replayAdmission(ctx, hunterID, contract)
	pass, err := p.attachBestEffortReplay(ctx, hunterID, id, sha256.Sum256(security.State.PeerCertificates[0].Raw), contract, admit)
	if err != nil {
		return err
	}
	defer p.detachBestEffortReplay(pass)
	if err := p.checkBestEffortReplayStream(ctx, hunterID, contract); err != nil {
		return err
	}
	if err := admit(func() error {
		if err := p.prepareBestEffortCallScopes(); err != nil {
			return replayProcessingStatus(ctx, err)
		}
		return nil
	}); err != nil {
		return err
	}
	flowControl := p.flowController.Determine()
	if err := p.checkBestEffortReplayStream(ctx, hunterID, contract); err != nil {
		return err
	}
	if err := confirmPacketStream(stream); err != nil {
		return err
	}
	recv, send, stop := packetStreamIO(ctx, contract.Retired(), stream)
	defer stop()
	if err := send(&data.StreamControl{
		FlowControl:               flowControl,
		RawLinkTypeBits:           packetwire.WireLinkTypeSelection(contract.RawLinkTypeOffer(), contract.RawLinkTypeBits()),
		PacketViewProfile:         contract.PacketViewProfile(),
		OfflineProvenanceVersion:  packetwire.OfflineProvenanceVersion,
		FragmentOriginalsVersion:  pass.fragmentOriginalsVersion,
		FragmentViewRecipeVersion: pass.fragmentViewRecipeVersion,
	}); err != nil {
		return err
	}
	for {
		if flowControl == data.FlowControl_FLOW_PAUSE {
			flowControl, err = p.waitBestEffortReplayFlow(ctx, hunterID, contract)
			if err != nil {
				return err
			}
			if err := send(&data.StreamControl{FlowControl: flowControl}); err != nil {
				return err
			}
		}
		wire, readErr := recv()
		if err := p.checkBestEffortReplayStream(ctx, hunterID, contract); err != nil {
			return err
		}
		if errors.Is(readErr, io.EOF) {
			if err := pass.finishStream(ctx, admit); err != nil {
				return err
			}
			return p.checkBestEffortReplayStream(ctx, hunterID, contract)
		}
		if readErr != nil {
			return readErr
		}
		if pass.sealed || pass.finished {
			return status.Error(codes.FailedPrecondition, "best-effort replay pass is sealed")
		}
		if err := id.ValidateBatch(hunterID, wire); err != nil {
			return status.Error(codes.InvalidArgument, err.Error())
		}
		if wire.Sequence <= pass.last {
			return status.Error(codes.FailedPrecondition, "best-effort replay batch sequence was already accepted")
		}
		if err := p.acceptBestEffortReplayBatch(ctx, hunterID, contract, pass, wire, time.Now()); err != nil {
			return err
		}
		flowControl = p.flowController.Determine()
		if err := send(&data.StreamControl{AckSequence: wire.Sequence, FlowControl: flowControl}); err != nil {
			return err
		}
	}
}

// When the peer pauses it cannot provide another batch to trigger a control
// acknowledgment. Poll the existing queue pressure without a second stream
// writer or a receive goroutine that could outlive this pass.
func (p *Processor) waitBestEffortReplayFlow(ctx context.Context, hunterID string, contract *hunter.PacketStreamContract) (data.FlowControl, error) {
	ticker := time.NewTicker(constants.PollingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return 0, status.FromContextError(ctx.Err()).Err()
		case <-contract.Retired():
			return 0, packetRegistrationRetired(ctx)
		case <-ticker.C:
			if err := p.checkBestEffortReplayStream(ctx, hunterID, contract); err != nil {
				return 0, err
			}
			if signal := p.flowController.Determine(); signal != data.FlowControl_FLOW_PAUSE {
				return signal, nil
			}
		}
	}
}

func (p *Processor) checkBestEffortReplayStream(ctx context.Context, hunterID string, contract *hunter.PacketStreamContract) error {
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	p.bestEffortReplay.mu.Lock()
	closed := p.bestEffortReplay.closed
	p.bestEffortReplay.mu.Unlock()
	if closed {
		return status.Error(codes.Unavailable, "best-effort replay admission is closed")
	}
	if !p.hunterManager.ValidatePacketStream(hunterID, contract) {
		return streamregistration.Packet.Retired(ctx, codes.FailedPrecondition, "packet stream registration was replaced")
	}
	if p.filterProcessingBlocked() {
		return status.Error(codes.Unavailable, "filter policy is faulted; packet processing blocked")
	}
	return nil
}

func (p *Processor) acceptBestEffortReplayBatch(ctx context.Context, hunterID string, contract *hunter.PacketStreamContract, pass *bestEffortReplayPass, wire *data.PacketBatch, receivedAt time.Time) error {
	if err := packetwire.ValidateBatchLinkTypes(wire, contract.RawLinkTypeBits()); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	decode := source.FromProtoBatchWithOfflineProvenanceE
	if pass.fragmentOriginalsVersion != 0 {
		decode = func(wire *data.PacketBatch) (*source.PacketBatch, error) {
			return source.FromProtoBatchWithOfflineFragmentViewsE(wire, pass.fragmentViewRecipeVersion)
		}
	} else if err := packetwire.ValidateBatchRepresentations(wire, contract.PacketViewProfile(), packetwire.OfflineProvenanceVersion); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	if err := learnedwire.ValidateBatchEvidence(wire, nil); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	batch, err := decode(wire)
	if errors.Is(err, packetwire.ErrFragmentViewRecipeUnsupported) {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	batch.RADIUSSourceTrusted = true
	batch.MediaSourceTrusted = true
	facts, _, err := preparedCallFacts(batch)
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if pass.physicalEpoch != "" && pass.physicalEpoch != facts.physical {
		return status.Error(codes.FailedPrecondition, "best-effort replay physical epoch changed")
	}
	err = p.hunterManager.RecordPreparedPacketReceipt(ctx, hunterID, contract, uint64(len(batch.Envelopes)), func() error {
		if pass.capture == nil {
			capture, err := p.beginPreparedCallCaptureForBestEffort(batch, pass.identity)
			if err != nil {
				return replayProcessingStatus(ctx, err)
			}
			pass.capture, pass.physicalEpoch = capture, facts.physical
		}
		return nil
	})
	if err != nil {
		return replayRegistrationError(ctx, err)
	}
	reportPacketBatchError(p.hunterManager.RecordPacketBatchReport(ctx, hunterID, contract, batchreport.New(wire, management.PacketBatchIngress_PACKET_BATCH_INGRESS_DIRECT, hunterID, receivedAt, management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, nil), receivedAt))
	if err := pass.capture.ProcessBatch(batch); err != nil {
		// Sinks can fail after processing an accepted prefix. Never replay the
		// batch into the same analysis owner or report successful EOF for it.
		pass.failed = true
		return replayProcessingStatus(ctx, err)
	}
	pass.last = wire.Sequence
	return nil
}

func (pass *bestEffortReplayPass) finishStream(ctx context.Context, admit replayAdmission) error {
	if err := admit(func() error {
		pass.sealed = true
		return nil
	}); err != nil {
		return err
	}
	// The seal committed under the registration. The lease stays attached
	// while its accepted output finishes without blocking re-registration.
	if err := finishBestEffortReplayCapture(ctx, pass); err != nil {
		return replayProcessingStatus(ctx, err)
	}
	return nil
}

func finishBestEffortReplayCapture(ctx context.Context, pass *bestEffortReplayPass) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if pass.capture != nil {
		if err := pass.capture.Finish(ctx); err != nil {
			return err
		}
		pass.capture = nil
	}
	pass.finished = true
	return nil
}

func replayProcessingStatus(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return status.FromContextError(ctx.Err()).Err()
	}
	return status.Errorf(codes.FailedPrecondition, "best-effort replay processing: %v", err)
}
