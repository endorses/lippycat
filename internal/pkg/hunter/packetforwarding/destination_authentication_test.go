//go:build hunter || all

package packetforwarding

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type destinationAuthenticationService struct {
	data.ReliablePacketServiceClient
	call func(context.Context, *data.RawDestinationAuthRequest, ...grpc.CallOption) (*data.RawDestinationAuthStatement, error)
}

func (s destinationAuthenticationService) AuthenticateDestination(ctx context.Context, request *data.RawDestinationAuthRequest, options ...grpc.CallOption) (*data.RawDestinationAuthStatement, error) {
	return s.call(ctx, request, options...)
}

func authenticationTestIdentity() *data.RawPacketIdentity {
	return &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "session", CaptureEpoch: "epoch", DestinationId: "authority", AckScope: "central"}
}

func authenticationTestStatement(t *testing.T, signer *packetreceipt.Signer, request *data.RawDestinationAuthRequest, decision data.RawDestinationAuthDecision) *data.RawDestinationAuthStatement {
	t.Helper()
	statement := &data.RawDestinationAuthStatement{Version: packetreceipt.DestinationAuthenticationVersion, Identity: proto.Clone(request.Identity).(*data.RawPacketIdentity), Challenge: bytes.Clone(request.Challenge), Decision: decision}
	require.NoError(t, signer.SignDestinationAuthentication(statement))
	return statement
}

func TestRawDestinationAuthenticationUsesFreshNonceAndBoundedRPC(t *testing.T) {
	signer, verifier := rawAuthority(t)
	identity := authenticationTestIdentity()
	var previous []byte
	service := destinationAuthenticationService{call: func(_ context.Context, request *data.RawDestinationAuthRequest, options ...grpc.CallOption) (*data.RawDestinationAuthStatement, error) {
		require.NoError(t, packetreceipt.ValidateDestinationAuthRequest(request))
		require.Empty(t, request.RelayId)
		require.NotEqual(t, previous, request.Challenge)
		previous = bytes.Clone(request.Challenge)
		require.True(t, proto.Equal(identity, request.Identity))
		var send, receive int
		for _, option := range options {
			switch option := option.(type) {
			case grpc.MaxSendMsgSizeCallOption:
				send = option.MaxSendMsgSize
			case grpc.MaxRecvMsgSizeCallOption:
				receive = option.MaxRecvMsgSize
			}
		}
		require.Equal(t, packetreceipt.MaxDestinationAuthenticationRequestBytes, send)
		require.Equal(t, packetreceipt.MaxDestinationAuthenticationStatementBytes, receive)
		return authenticationTestStatement(t, signer, request, data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_GRANTED), nil
	}}
	for range 2 {
		proof, err := RequestDestinationAuthentication(t.Context(), service, identity, verifier)
		require.NoError(t, err)
		require.True(t, proof.Granted())
		require.True(t, proof.MatchesIdentity(identity))
		_, rejected := proof.RejectionReason()
		require.False(t, rejected)
		other := proto.Clone(identity).(*data.RawPacketIdentity)
		other.CaptureEpoch = "successor"
		require.False(t, proof.MatchesIdentity(other))
	}
}

func TestRawDestinationAuthenticationRejectsOldNonceForSameCustody(t *testing.T) {
	signer, verifier := rawAuthority(t)
	var old *data.RawDestinationAuthStatement
	service := destinationAuthenticationService{call: func(_ context.Context, request *data.RawDestinationAuthRequest, _ ...grpc.CallOption) (*data.RawDestinationAuthStatement, error) {
		if old == nil {
			old = authenticationTestStatement(t, signer, request, data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_PERMISSION_DENIED)
		}
		return proto.Clone(old).(*data.RawDestinationAuthStatement), nil
	}}
	first, err := requestDestinationAuthentication(t.Context(), service, authenticationTestIdentity(), verifier, bytes.NewReader(bytes.Repeat([]byte{1}, 32)))
	require.NoError(t, err)
	reason, rejected := first.RejectionReason()
	require.True(t, rejected)
	require.Equal(t, destinationaccess.ReasonPermissionDenied, reason)
	second, err := requestDestinationAuthentication(t.Context(), service, authenticationTestIdentity(), verifier, bytes.NewReader(bytes.Repeat([]byte{2}, 32)))
	require.Error(t, err)
	require.Nil(t, second, "old signed denial cannot block this fresh attempt")
}

func TestRawDestinationAuthenticationOnlyVerifiedStatementsSupplyRejection(t *testing.T) {
	signer, verifier := rawAuthority(t)
	for decision, want := range map[data.RawDestinationAuthDecision]destinationaccess.Reason{
		data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_PERMISSION_DENIED:       destinationaccess.ReasonPermissionDenied,
		data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_AUTHENTICATION_REJECTED: destinationaccess.ReasonAuthenticationRejected,
	} {
		service := destinationAuthenticationService{call: func(_ context.Context, request *data.RawDestinationAuthRequest, _ ...grpc.CallOption) (*data.RawDestinationAuthStatement, error) {
			return authenticationTestStatement(t, signer, request, decision), nil
		}}
		proof, err := RequestDestinationAuthentication(t.Context(), service, authenticationTestIdentity(), verifier)
		require.NoError(t, err)
		require.False(t, proof.Granted())
		reason, rejected := proof.RejectionReason()
		require.True(t, rejected)
		require.Equal(t, want, reason)
	}
	for _, code := range []codes.Code{codes.Unauthenticated, codes.PermissionDenied, codes.Unimplemented, codes.Unavailable} {
		service := destinationAuthenticationService{call: func(context.Context, *data.RawDestinationAuthRequest, ...grpc.CallOption) (*data.RawDestinationAuthStatement, error) {
			return nil, status.Error(code, "unsigned operation failure")
		}}
		proof, err := RequestDestinationAuthentication(t.Context(), service, authenticationTestIdentity(), verifier)
		require.Equal(t, code, status.Code(err))
		require.Nil(t, proof)
		_, rejected := proof.RejectionReason()
		require.False(t, rejected)
	}
	var zero DestinationAuthentication
	require.False(t, zero.Granted())
	require.False(t, zero.MatchesIdentity(authenticationTestIdentity()))
	_, rejected := zero.RejectionReason()
	require.False(t, rejected)
}

func TestRawDestinationAuthenticationCannotBorrowMutableRequestOrCanceledContext(t *testing.T) {
	signer, verifier := rawAuthority(t)
	for _, cancelResponse := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		service := destinationAuthenticationService{call: func(_ context.Context, request *data.RawDestinationAuthRequest, _ ...grpc.CallOption) (*data.RawDestinationAuthStatement, error) {
			if cancelResponse {
				cancel()
			} else {
				request.Identity.SourceId = "another-origin"
			}
			return authenticationTestStatement(t, signer, request, data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_GRANTED), nil
		}}
		proof, err := RequestDestinationAuthentication(ctx, service, authenticationTestIdentity(), verifier)
		require.Error(t, err)
		require.Nil(t, proof)
		if cancelResponse {
			require.ErrorIs(t, err, context.Canceled)
		}
		cancel()
	}
}

func TestRawDestinationAuthenticationEntropyFailurePrecedesRPC(t *testing.T) {
	_, verifier := rawAuthority(t)
	called := false
	service := destinationAuthenticationService{call: func(context.Context, *data.RawDestinationAuthRequest, ...grpc.CallOption) (*data.RawDestinationAuthStatement, error) {
		called = true
		return nil, errors.New("must not call")
	}}
	proof, err := requestDestinationAuthentication(t.Context(), service, authenticationTestIdentity(), verifier, bytes.NewReader([]byte{1}))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Nil(t, proof)
	require.False(t, called)
}

type destinationAuthenticationEntropy func([]byte) (int, error)

func (read destinationAuthenticationEntropy) Read(p []byte) (int, error) { return read(p) }

func TestRawDestinationAuthenticationCanceledEntropyCannotStartRPC(t *testing.T) {
	_, verifier := rawAuthority(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	called := false
	service := destinationAuthenticationService{call: func(context.Context, *data.RawDestinationAuthRequest, ...grpc.CallOption) (*data.RawDestinationAuthStatement, error) {
		called = true
		return nil, errors.New("must not call")
	}}
	entropy := destinationAuthenticationEntropy(func(p []byte) (int, error) {
		clear(p)
		cancel()
		return len(p), nil
	})
	proof, err := requestDestinationAuthentication(ctx, service, authenticationTestIdentity(), verifier, entropy)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, proof)
	require.False(t, called)
}
