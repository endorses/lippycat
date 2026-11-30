//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/eventloss"
	"github.com/endorses/lippycat/internal/pkg/processor/downstream"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// Fingerprints bind a verified TLS connection to its registration without
// imposing a new relationship between configured node IDs and certificate SANs.
// Explicit insecure/API-key transports keep their existing registration policy.
func lossPeerFingerprint(ctx context.Context) []byte {
	remote, ok := peer.FromContext(ctx)
	if !ok {
		return nil
	}
	info, ok := remote.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.VerifiedChains) == 0 || len(info.State.VerifiedChains[0]) == 0 {
		return nil
	}
	leaf := info.State.VerifiedChains[0][0]
	if leaf == nil || len(leaf.Raw) == 0 {
		return nil
	}
	digest := sha256.Sum256(leaf.Raw)
	return digest[:]
}
func (p *Processor) negotiateLossReports(ctx context.Context, id string, c *management.EventForwardingCapabilities, mode management.ForwardingMode) (uint32, []byte, error) {
	if c.GetLossReportVersion() != eventloss.Version || mode != management.ForwardingMode_FORWARDING_MODE_EVENTS || p.eventIngress == nil {
		return 0, nil, nil
	}
	generation := make([]byte, eventloss.GenerationBytes)
	if _, err := rand.Read(generation); err != nil {
		return 0, nil, status.Error(codes.Internal, "cannot allocate loss report registration identity")
	}
	return eventloss.Version, generation, nil
}

func (p *Processor) ReportEventLosses(ctx context.Context, req *management.EventLossReportRequest) (*management.EventLossReportReceipt, error) {
	if req == nil || len(req.ProtoReflect().GetUnknown()) != 0 || req.Version != eventloss.Version || req.SenderNodeId == "" || len(req.RegistrationGeneration) != eventloss.GenerationBytes {
		return nil, status.Error(codes.InvalidArgument, "incomplete loss report registration")
	}
	i := p.eventIngress
	if i == nil || i.lossReceipts == nil {
		return nil, status.Error(codes.FailedPrecondition, "loss receipt ingress is unavailable")
	}
	if len(req.EncodedBatch) > i.maxBatchBytes {
		return nil, status.Error(codes.ResourceExhausted, "loss report exceeds ingress batch limit")
	}
	if req.IngressProfile != uint32(i.profile) {
		return nil, status.Error(codes.FailedPrecondition, "loss report ingress profile differs from receiver")
	}
	batch, err := eventloss.Decode(req.EncodedBatch, req.BatchSha256)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid immutable loss carrier")
	}
	if batch.SourceNodeId != req.SourceNodeId || batch.ProducerSessionId != req.ProducerSessionId || batch.BatchSequence != req.BatchSequence || batch.SemanticProfileRevision != supportedEventSemanticProfile {
		return nil, status.Error(codes.InvalidArgument, "loss carrier identity differs from report")
	}
	peerFingerprint := lossPeerFingerprint(ctx)
	admit := func(mode management.ForwardingMode, major, revision uint32, binding []byte) error {
		if len(binding) > 0 && subtle.ConstantTimeCompare(binding, peerFingerprint) != 1 {
			return status.Error(codes.PermissionDenied, "loss report peer differs from authenticated registration")
		}

		if mode != management.ForwardingMode_FORWARDING_MODE_EVENTS || major != 1 || revision != supportedEventSemanticProfile {
			return status.Error(codes.PermissionDenied, "registration does not authorize loss carrier profile")
		}
		if p.filterProcessingBlocked() {
			return status.Error(codes.Unavailable, "filter policy is faulted")
		}
		i.mu.Lock()
		defer i.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		if i.closed {
			return status.Error(codes.Unavailable, "loss ingress is closed")
		}
		if err := i.lossReceipts.admit(batch, req.EncodedBatch, req.BatchSha256, i.wal); err != nil {
			if errors.Is(err, errEventWALUncertain) {
				return status.Error(codes.FailedPrecondition, err.Error())
			}
			return status.Error(codes.ResourceExhausted, err.Error())
		}
		return nil
	}
	// A sender can have both a hunter and processor identity (tap). Try the
	// exact generation in each namespace; no token crosses registration domains.
	err = p.hunterManager.WithLossReportRegistration(ctx, req.SenderNodeId, req.RegistrationGeneration, func(c hunter.ForwardingContract) error {
		if req.SourceNodeId != req.SenderNodeId {
			return status.Error(codes.PermissionDenied, "hunter cannot report another origin")
		}
		return admit(c.Mode, c.EventAPIMajor, c.SemanticProfileRevision, c.LossReportPeerFingerprint)
	})
	if err != nil && status.Code(err) == codes.Unknown && p.downstreamManager != nil {
		err = p.downstreamManager.WithLossReportRegistration(ctx, req.SenderNodeId, req.RegistrationGeneration, func(c downstream.ForwardingContract) error {
			allowed := req.SourceNodeId == req.SenderNodeId
			for _, origin := range p.config.RelayOrigins[req.SenderNodeId] {
				if origin == req.SourceNodeId {
					allowed = true
				}
			}
			if !allowed {
				return status.Error(codes.PermissionDenied, "loss relay is not delegated this origin")
			}
			return admit(c.Mode, c.EventAPIMajor, c.SemanticProfileRevision, c.LossReportPeerFingerprint)
		})
	}
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, status.FromContextError(err).Err()
		}
		if status.Code(err) == codes.Unknown {
			return nil, status.Error(codes.PermissionDenied, "loss report registration was replaced or not negotiated")
		}
		return nil, err
	}
	return &management.EventLossReportReceipt{Version: eventloss.Version, SourceNodeId: req.SourceNodeId, ProducerSessionId: req.ProducerSessionId, BatchSequence: req.BatchSequence, BatchSha256: append([]byte(nil), req.BatchSha256...), RegistrationGeneration: append([]byte(nil), req.RegistrationGeneration...), IngressProfile: req.IngressProfile, Durable: i.wal != nil}, nil
}
