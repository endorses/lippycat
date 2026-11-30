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
	identity, previous packetwire.BestEffortReplayIdentity
	peer               [sha256.Size]byte
	attached           bool // protected by the receiver mutex
	last               uint64
	physicalEpoch      string
	capture            *preparedCallCapture
	sealed, finished   bool
	failed             bool
}

func (p *Processor) attachBestEffortReplay(ctx context.Context, hunterID string, id packetwire.BestEffortReplayIdentity, certificate [sha256.Size]byte) (*bestEffortReplayPass, error) {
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
		previous := owners.passes[hunterID]
		if previous != nil {
			if previous.attached {
				return nil, status.Error(codes.Aborted, "best-effort replay source already has an active stream")
			}
			if previous.previous == id {
				return nil, status.Error(codes.FailedPrecondition, "best-effort replay pass is retired")
			}
			if previous.identity == id {
				if previous.peer != certificate {
					return nil, status.Error(codes.PermissionDenied, "best-effort replay peer changed")
				}
				if previous.failed {
					return nil, status.Error(codes.FailedPrecondition, "best-effort replay pass did not settle")
				}
				previous.attached = true
				return previous, nil
			}
			if !previous.finished && previous.peer != certificate {
				return nil, status.Error(codes.PermissionDenied, "best-effort replay peer changed before retirement")
			}
			// An expressly different pass may join the detached accepted prefix.
			// This transfer does not confirm EOF for the earlier transport.
			if err := owners.finishDetachedLocked(ctx, previous); err != nil {
				return nil, replayProcessingStatus(ctx, err)
			}
			if err := owners.admissionErrorLocked(ctx); err != nil {
				return nil, err
			}
		} else if len(owners.passes) >= limit {
			if err := p.reclaimBestEffortReplaySlotLocked(ctx); err != nil {
				return nil, err
			}
			continue // A concurrent stream may have claimed the source during cleanup.
		}
		pass := &bestEffortReplayPass{identity: id, peer: certificate, attached: true}
		if previous != nil {
			pass.previous = previous.identity
		}
		if owners.passes == nil {
			owners.passes = make(map[string]*bestEffortReplayPass)
		}
		owners.passes[hunterID] = pass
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
func (r *bestEffortReplayReceiver) finishDetachedLocked(ctx context.Context, pass *bestEffortReplayPass) error {
	if pass.finished {
		return nil
	}
	pass.attached, pass.failed = true, true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		pass.attached = false
	}()
	return finishBestEffortReplayCapture(ctx, pass)
}

func (p *Processor) reclaimBestEffortReplaySlotLocked(ctx context.Context) error {
	owners := &p.bestEffortReplay
	for source, pass := range owners.passes {
		if pass.attached {
			continue
		}
		if _, registered := p.hunterManager.Get(source); registered {
			continue
		}
		if err := owners.finishDetachedLocked(ctx, pass); err != nil {
			return replayProcessingStatus(ctx, err)
		}
		if err := owners.admissionErrorLocked(ctx); err != nil {
			return err
		}
		// A returning source may still query the outcome as long as its
		// registration is back before the detached replay is forgotten.
		if _, registered := p.hunterManager.Get(source); !registered {
			delete(owners.passes, source)
			return nil
		}
		break // The table may have changed while the receiver lock was released.
	}
	return status.Error(codes.ResourceExhausted, "best-effort replay receiver capacity unavailable")
}

func (p *Processor) detachBestEffortReplay(pass *bestEffortReplayPass) {
	p.bestEffortReplay.mu.Lock()
	defer p.bestEffortReplay.mu.Unlock()
	pass.attached = false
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
	pass, err := p.attachBestEffortReplay(ctx, hunterID, id, sha256.Sum256(security.State.PeerCertificates[0].Raw))
	if err != nil {
		return err
	}
	defer p.detachBestEffortReplay(pass)
	if err := p.checkBestEffortReplayStream(ctx, hunterID, contract); err != nil {
		return err
	}
	if err := p.prepareBestEffortCallScopes(); err != nil {
		return replayProcessingStatus(ctx, err)
	}
	flowControl := p.flowController.Determine()
	if err := stream.Send(&data.StreamControl{
		FlowControl:              flowControl,
		RawLinkTypeBits:          packetwire.WireLinkTypeSelection(contract.RawLinkTypeOffer(), contract.RawLinkTypeBits()),
		PacketViewProfile:        contract.PacketViewProfile(),
		OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
	}); err != nil {
		return err
	}
	for {
		if flowControl == data.FlowControl_FLOW_PAUSE {
			flowControl, err = p.waitBestEffortReplayFlow(ctx, hunterID, contract)
			if err != nil {
				return err
			}
			if err := stream.Send(&data.StreamControl{FlowControl: flowControl}); err != nil {
				return err
			}
		}
		wire, readErr := stream.Recv()
		if err := p.checkBestEffortReplayStream(ctx, hunterID, contract); err != nil {
			return err
		}
		if errors.Is(readErr, io.EOF) {
			if err := finishBestEffortReplayCapture(ctx, pass); err != nil {
				return replayProcessingStatus(ctx, err)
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
		if err := stream.Send(&data.StreamControl{AckSequence: wire.Sequence, FlowControl: flowControl}); err != nil {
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
		return status.Error(codes.FailedPrecondition, "packet stream registration was replaced")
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
	if err := packetwire.ValidateBatchRepresentations(wire, contract.PacketViewProfile(), packetwire.OfflineProvenanceVersion); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	if err := learnedwire.ValidateBatchEvidence(wire, nil); err != nil {
		return status.Error(codes.FailedPrecondition, err.Error())
	}
	batch, err := source.FromProtoBatchWithOfflineProvenanceE(wire)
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
	if pass.capture == nil {
		pass.capture, err = p.beginPreparedCallCaptureForBestEffort(batch, pass.identity)
		if err != nil {
			return replayProcessingStatus(ctx, err)
		}
		pass.physicalEpoch = facts.physical
	}
	if err := p.hunterManager.RecordPacketReceipt(ctx, hunterID, contract, uint64(len(batch.Envelopes))); err != nil {
		if errors.Is(err, hunter.ErrPacketStreamRegistration) {
			return status.Error(codes.FailedPrecondition, "packet stream registration was replaced")
		}
		return status.FromContextError(err).Err()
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

func finishBestEffortReplayCapture(ctx context.Context, pass *bestEffortReplayPass) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	pass.sealed = true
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
