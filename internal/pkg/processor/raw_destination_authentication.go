//go:build processor || tap || all

package processor

import (
	"context"
	"errors"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/processor/downstream"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// AuthenticateDestination proves fresh access to the configured raw authority
// without accepting packets, opening a producer session or changing custody.
// Failed origin/delegation checks never become signed denials for another source.
func (p *Processor) AuthenticateDestination(ctx context.Context, request *data.RawDestinationAuthRequest) (*data.RawDestinationAuthStatement, error) {
	version, err := packetreceipt.SelectDestinationAuthenticationVersion(request)
	if err != nil {
		if errors.Is(err, packetreceipt.ErrDestinationAuthenticationUnsupported) {
			return nil, status.Error(codes.Unimplemented, "raw destination authentication version unsupported")
		}
		return nil, status.Error(codes.InvalidArgument, "invalid raw destination authentication request")
	}
	pin, err := p.rawDestinationRegistration(ctx, request)
	if err != nil {
		return nil, err
	}
	// A relay forwards only an authenticated origin and current registration.
	// Its locks are released for the network call and checked again at return.
	id := request.Identity
	if id.AckScope == "central" && (p.packetCustody == nil || p.config.PacketCustody.Store.DestinationID != id.DestinationId) {
		if p.upstreamManager == nil {
			return nil, status.Error(codes.FailedPrecondition, "raw destination authentication route unavailable")
		}
		statement, err := p.upstreamManager.AuthenticateDestination(ctx, request)
		if err != nil {
			return nil, err
		}
		if err := pin(func() error { return p.rawDestinationPolicyReady(ctx) }); err != nil {
			return nil, rawDestinationRegistrationError(err)
		}
		return statement, nil
	}
	if p.packetCustody == nil || p.config.PacketCustody.Store.DestinationID != id.DestinationId {
		return nil, status.Error(codes.FailedPrecondition, "requested raw destination unavailable")
	}
	if p.upstreamManager != nil && p.upstreamManager.Configured() {
		return nil, status.Error(codes.FailedPrecondition, "raw receiver scope with external upstream is unsupported")
	}
	statement := &data.RawDestinationAuthStatement{
		Version:   version,
		Identity:  proto.Clone(id).(*data.RawPacketIdentity),
		Challenge: append([]byte(nil), request.Challenge...),
		Decision:  data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_GRANTED,
	}
	err = pin(func() error {
		if err := p.rawDestinationPolicyReady(ctx); err != nil {
			return err
		}
		p.packetCustody.currentMu.Lock()
		defer p.packetCustody.currentMu.Unlock()
		if p.packetCustody.closing {
			return status.Error(codes.Unavailable, "raw destination is closing")
		}
		if err := p.packetCustody.signer.SignDestinationAuthentication(statement); err != nil {
			return status.Error(codes.Internal, "raw destination authentication signing unavailable")
		}
		return p.rawDestinationPolicyReady(ctx)
	})
	if err != nil {
		return nil, rawDestinationRegistrationError(err)
	}
	return statement, nil
}

// The returned callback pins only local work. Do not call manager methods or
// forward an RPC while it holds the registration locks.
func (p *Processor) rawDestinationRegistration(ctx context.Context, request *data.RawDestinationAuthRequest) (func(func() error) error, error) {
	if err := p.rawDestinationPolicyReady(ctx); err != nil {
		return nil, err
	}
	if request.RelayId == "" {
		if !radiusStreamSourceTrusted(ctx, request.Identity.SourceId) {
			return nil, status.Error(codes.Unauthenticated, "raw origin must match verified client certificate")
		}
		contract, ok := p.hunterManager.AdmitPacketStream(request.Identity.SourceId)
		if !ok {
			return nil, status.Error(codes.FailedPrecondition, "raw authentication requires packet-mode hunter registration")
		}
		return func(fn func() error) error {
			return p.hunterManager.WithPacketStreamRegistration(ctx, request.Identity.SourceId, contract, fn)
		}, nil
	}
	if !radiusStreamSourceTrusted(ctx, request.RelayId) {
		return nil, status.Error(codes.Unauthenticated, "raw relay must match verified client certificate")
	}
	delegated := false
	for _, origin := range p.config.RelayOrigins[request.RelayId] {
		if origin == request.Identity.SourceId {
			delegated = true
			break
		}
	}
	if !delegated {
		return nil, status.Error(codes.PermissionDenied, "raw relay is not delegated this origin")
	}
	contract, ok := p.downstreamManager.AdmitPacketStream(request.RelayId)
	if !ok {
		return nil, status.Error(codes.FailedPrecondition, "raw authentication requires packet-mode relay registration")
	}
	return func(fn func() error) error {
		return p.downstreamManager.WithPacketStreamRegistration(ctx, request.RelayId, contract, fn)
	}, nil
}

func (p *Processor) rawDestinationPolicyReady(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return status.FromContextError(err).Err()
	}
	if p.ctx != nil && p.ctx.Err() != nil {
		return status.Error(codes.Unavailable, "raw destination is stopping")
	}
	if p.filterProcessingBlocked() {
		return status.Error(codes.Unavailable, "raw policy not ready")
	}
	return nil
}

func rawDestinationRegistrationError(err error) error {
	if errors.Is(err, hunter.ErrPacketStreamRegistration) || errors.Is(err, downstream.ErrPacketStreamRegistration) {
		return status.Error(codes.FailedPrecondition, "raw authentication registration replaced")
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return status.FromContextError(err).Err()
	}
	return err
}
