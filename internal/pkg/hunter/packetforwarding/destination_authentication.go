//go:build hunter || all

package packetforwarding

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

// DestinationAuthentication is a verified response to one fresh challenge. It
// grants no custody and does not mutate access state. The connection owner must
// still pin its current generation, packet pass, full identity and startup block
// before using the result. A zero value carries no authentication decision.
type DestinationAuthentication struct {
	identity *data.RawPacketIdentity
	decision data.RawDestinationAuthDecision
}

// DestinationAuthenticationIdentity binds a setup attempt to this transport's
// immutable identity. Callers own the returned copy.
func (s *Stream) DestinationAuthenticationIdentity() *data.RawPacketIdentity {
	if s == nil || s.identity == nil {
		return nil
	}
	return proto.Clone(s.identity).(*data.RawPacketIdentity)
}

func (a *DestinationAuthentication) MatchesIdentity(identity *data.RawPacketIdentity) bool {
	return a != nil && a.identity != nil && proto.Equal(a.identity, identity)
}

func (a *DestinationAuthentication) Granted() bool {
	return a != nil && a.identity != nil && a.decision == data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_GRANTED
}

func (a *DestinationAuthentication) RejectionReason() (destinationaccess.Reason, bool) {
	if a == nil || a.identity == nil {
		return "", false
	}
	switch a.decision {
	case data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_PERMISSION_DENIED:
		return destinationaccess.ReasonPermissionDenied, true
	case data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_AUTHENTICATION_REJECTED:
		return destinationaccess.ReasonAuthenticationRejected, true
	default:
		return "", false
	}
}

// RequestDestinationAuthentication authenticates the configured end authority,
// including through a relay. Bare RPC status and compatibility readiness never
// supply proof. Every call uses a fresh nonce, even for the same retained identity.
func RequestDestinationAuthentication(ctx context.Context, service data.ReliablePacketServiceClient, identity *data.RawPacketIdentity, verifier *packetreceipt.Verifier) (*DestinationAuthentication, error) {
	return requestDestinationAuthentication(ctx, service, identity, verifier, rand.Reader)
}

func requestDestinationAuthentication(ctx context.Context, service data.ReliablePacketServiceClient, identity *data.RawPacketIdentity, verifier *packetreceipt.Verifier, entropy io.Reader) (*DestinationAuthentication, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if service == nil || verifier == nil || packetreceipt.ValidIdentity(identity) != nil {
		return nil, errors.New("raw destination authentication requires a service, verifier and valid identity")
	}
	challenge := make([]byte, packetreceipt.DestinationAuthenticationChallengeSize)
	if _, err := io.ReadFull(entropy, challenge); err != nil {
		return nil, fmt.Errorf("generate raw destination authentication challenge: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expected := &data.RawDestinationAuthRequest{
		SupportedVersions: []uint32{packetreceipt.DestinationAuthenticationVersion},
		Identity:          proto.Clone(identity).(*data.RawPacketIdentity),
		Challenge:         challenge,
	}
	if err := packetreceipt.ValidateDestinationAuthRequest(expected); err != nil {
		return nil, err
	}
	// Keep verification input private even for in-process service adapters.
	statement, err := service.AuthenticateDestination(ctx, proto.Clone(expected).(*data.RawDestinationAuthRequest),
		grpc.MaxCallSendMsgSize(packetreceipt.MaxDestinationAuthenticationRequestBytes),
		grpc.MaxCallRecvMsgSize(packetreceipt.MaxDestinationAuthenticationStatementBytes))
	if err != nil {
		return nil, fmt.Errorf("authenticate raw destination: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if statement == nil || proto.Size(statement) > packetreceipt.MaxDestinationAuthenticationStatementBytes {
		return nil, errors.New("invalid raw destination authentication response size")
	}
	// Verification and decision publication use the same private response value.
	statement = proto.Clone(statement).(*data.RawDestinationAuthStatement)
	if err := verifier.VerifyDestinationAuthentication(statement, expected); err != nil {
		return nil, fmt.Errorf("verify raw destination authentication: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &DestinationAuthentication{identity: expected.Identity, decision: statement.Decision}, nil
}
