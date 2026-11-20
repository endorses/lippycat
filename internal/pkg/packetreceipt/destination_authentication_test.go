package packetreceipt

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"net"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

func destinationAuthRequest() *data.RawDestinationAuthRequest {
	return &data.RawDestinationAuthRequest{SupportedVersions: []uint32{1}, Identity: &data.RawPacketIdentity{SourceId: "origin", ProducerSessionId: "session", CaptureEpoch: "epoch", DestinationId: "authority", AckScope: "central"}, Challenge: bytes.Repeat([]byte{0x23}, 32)}
}
func destinationAuthStatement(request *data.RawDestinationAuthRequest) *data.RawDestinationAuthStatement {
	return &data.RawDestinationAuthStatement{Version: 1, Identity: proto.Clone(request.Identity).(*data.RawPacketIdentity), Challenge: bytes.Clone(request.Challenge), Decision: data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_GRANTED}
}

func TestDestinationAuthenticationSignatureBindsFreshRequestAndDecision(t *testing.T) {
	signer, verifier := receiptAuthority(t, "authority")
	request := destinationAuthRequest()
	statement := destinationAuthStatement(request)
	require.NoError(t, signer.SignDestinationAuthentication(statement))
	require.NoError(t, verifier.VerifyDestinationAuthentication(statement, request))
	mutations := map[string]func(*data.RawDestinationAuthStatement){
		"signature": func(s *data.RawDestinationAuthStatement) { s.Signature[0] ^= 1 }, "version": func(s *data.RawDestinationAuthStatement) { s.Version++ }, "decision": func(s *data.RawDestinationAuthStatement) {
			s.Decision = data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_PERMISSION_DENIED
		}, "authority": func(s *data.RawDestinationAuthStatement) { s.AuthorityId = "relay" }, "source": func(s *data.RawDestinationAuthStatement) { s.Identity.SourceId = "other" }, "session": func(s *data.RawDestinationAuthStatement) { s.Identity.ProducerSessionId = "other" }, "epoch": func(s *data.RawDestinationAuthStatement) { s.Identity.CaptureEpoch = "other" }, "destination": func(s *data.RawDestinationAuthStatement) { s.Identity.DestinationId = "other" }, "scope": func(s *data.RawDestinationAuthStatement) { s.Identity.AckScope = "receiver" }, "nonce": func(s *data.RawDestinationAuthStatement) { s.Challenge[0] ^= 1 }, "unknown": func(s *data.RawDestinationAuthStatement) { s.ProtoReflect().SetUnknown([]byte{0xf8, 7, 1}) }, "nested unknown": func(s *data.RawDestinationAuthStatement) { s.Identity.ProtoReflect().SetUnknown([]byte{0xf8, 7, 1}) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			copyStatement := proto.Clone(statement).(*data.RawDestinationAuthStatement)
			mutate(copyStatement)
			require.Error(t, verifier.VerifyDestinationAuthentication(copyStatement, request))
		})
	}
	next := proto.Clone(request).(*data.RawDestinationAuthRequest)
	next.Challenge[0] ^= 1
	require.Error(t, verifier.VerifyDestinationAuthentication(statement, next), "same durable identity with a new attempt rejects replay")
	require.NoError(t, verifier.VerifyDestinationAuthentication(statement, request), "an outstanding request is idempotent; owner/generation consumption belongs to caller")
	relay := proto.Clone(request).(*data.RawDestinationAuthRequest)
	relay.RelayId = "relay-node"
	require.NoError(t, verifier.VerifyDestinationAuthentication(statement, relay), "routing field is outside end authority signing scope")
	_, wrong := receiptAuthority(t, "authority")
	require.Error(t, wrong.VerifyDestinationAuthentication(statement, request))
	for _, decision := range []data.RawDestinationAuthDecision{data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_PERMISSION_DENIED, data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_AUTHENTICATION_REJECTED} {
		signed := destinationAuthStatement(request)
		signed.Decision = decision
		require.NoError(t, signer.SignDestinationAuthentication(signed))
		require.NoError(t, verifier.VerifyDestinationAuthentication(signed, request))
	}
}

func TestDestinationAuthenticationBoundedRequestAndVersionSelection(t *testing.T) {
	tests := map[string]func(*data.RawDestinationAuthRequest){"nil identity": func(r *data.RawDestinationAuthRequest) { r.Identity = nil }, "short challenge": func(r *data.RawDestinationAuthRequest) { r.Challenge = r.Challenge[:31] }, "long challenge": func(r *data.RawDestinationAuthRequest) { r.Challenge = make([]byte, 33) }, "no offers": func(r *data.RawDestinationAuthRequest) { r.SupportedVersions = nil }, "zero offer": func(r *data.RawDestinationAuthRequest) { r.SupportedVersions = []uint32{0, 1} }, "duplicate offer": func(r *data.RawDestinationAuthRequest) { r.SupportedVersions = []uint32{1, 1} }, "too many offers": func(r *data.RawDestinationAuthRequest) { r.SupportedVersions = []uint32{1, 2, 3, 4, 5} }, "relay length": func(r *data.RawDestinationAuthRequest) { r.RelayId = string(bytes.Repeat([]byte{'x'}, 257)) }, "relay whitespace": func(r *data.RawDestinationAuthRequest) { r.RelayId = "relay node" }, "source length": func(r *data.RawDestinationAuthRequest) { r.Identity.SourceId = string(bytes.Repeat([]byte{'x'}, 257)) }, "unknown": func(r *data.RawDestinationAuthRequest) { r.ProtoReflect().SetUnknown([]byte{0xf8, 7, 1}) }, "nested unknown": func(r *data.RawDestinationAuthRequest) { r.Identity.ProtoReflect().SetUnknown([]byte{0xf8, 7, 1}) }}
	require.Error(t, ValidateDestinationAuthRequest(nil))
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			request := destinationAuthRequest()
			mutate(request)
			require.Error(t, ValidateDestinationAuthRequest(request))
			_, err := SelectDestinationAuthenticationVersion(request)
			require.Error(t, err)
		})
	}
	request := destinationAuthRequest()
	request.SupportedVersions = []uint32{2, 3, 4, 1}
	request.RelayId = string(bytes.Repeat([]byte{'x'}, 256))
	require.NoError(t, ValidateDestinationAuthRequest(request))
	version, err := SelectDestinationAuthenticationVersion(request)
	require.NoError(t, err)
	require.Equal(t, DestinationAuthenticationVersion, version)
	request.SupportedVersions = []uint32{2}
	require.NoError(t, ValidateDestinationAuthRequest(request))
	_, err = SelectDestinationAuthenticationVersion(request)
	require.ErrorIs(t, err, ErrDestinationAuthenticationUnsupported)
}

func TestDestinationAuthenticationSigningRejectsMalformedWithoutMutation(t *testing.T) {
	signer, verifier := receiptAuthority(t, "authority")
	request := destinationAuthRequest()
	tests := map[string]func(*data.RawDestinationAuthStatement){"version zero": func(s *data.RawDestinationAuthStatement) { s.Version = 0 }, "version future": func(s *data.RawDestinationAuthStatement) { s.Version = 2 }, "no decision": func(s *data.RawDestinationAuthStatement) { s.Decision = 0 }, "unknown decision": func(s *data.RawDestinationAuthStatement) { s.Decision = 99 }, "authority": func(s *data.RawDestinationAuthStatement) { s.AuthorityId = "other" }, "signature length": func(s *data.RawDestinationAuthStatement) {
		s.Signature = make([]byte, MaxDestinationAuthenticationSignatureBytes+1)
	}, "nonce": func(s *data.RawDestinationAuthStatement) { s.Challenge = nil }, "identity": func(s *data.RawDestinationAuthStatement) { s.Identity = nil }, "unknown": func(s *data.RawDestinationAuthStatement) { s.ProtoReflect().SetUnknown([]byte{0xf8, 7, 1}) }}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			statement := destinationAuthStatement(request)
			mutate(statement)
			before := proto.Clone(statement)
			require.Error(t, signer.SignDestinationAuthentication(statement))
			require.True(t, proto.Equal(before, statement))
			require.Error(t, verifier.VerifyDestinationAuthentication(statement, request))
		})
	}
	var nilSigner *Signer
	var nilVerifier *Verifier
	require.Error(t, nilSigner.SignDestinationAuthentication(destinationAuthStatement(request)))
	require.Error(t, nilVerifier.VerifyDestinationAuthentication(destinationAuthStatement(request), request))
	require.Error(t, signer.SignDestinationAuthentication(nil))
	require.Error(t, verifier.VerifyDestinationAuthentication(nil, request))
}

func TestDestinationAuthenticationSupportedKeyAlgorithms(t *testing.T) {
	edPublic, edPrivate, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for name, key := range map[string]crypto.Signer{"ed25519": edPrivate, "ecdsa": ec, "rsa": rsaKey} {
		t.Run(name, func(t *testing.T) {
			signer := &Signer{authority: "authority", key: key}
			verifier := &Verifier{authority: "authority", key: key.Public()}
			request := destinationAuthRequest()
			statement := destinationAuthStatement(request)
			require.NoError(t, signer.SignDestinationAuthentication(statement))
			require.NoError(t, verifier.VerifyDestinationAuthentication(statement, request))
		})
	}
	_ = edPublic
}

func TestDestinationAuthenticationCanonicalDomainAndLegacySeparation(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	key := ed25519.NewKeyFromSeed(seed)
	request := destinationAuthRequest()
	request.Identity = &data.RawPacketIdentity{SourceId: "h", ProducerSessionId: "s", CaptureEpoch: "e", DestinationId: "a", AckScope: "central"}
	request.Challenge = make([]byte, 32)
	statement := destinationAuthStatement(request)
	statement.AuthorityId = "authority"
	unsigned, err := hex.DecodeString("080112150a01681201731a01652201612a0763656e7472616c1a20000000000000000000000000000000000000000000000000000000000000000020012a09617574686f72697479")
	require.NoError(t, err)
	expected := append([]byte("lippycat/raw-destination-authentication/v1\x00"), unsigned...)
	input, err := destinationAuthenticationBytes(statement)
	require.NoError(t, err)
	require.Equal(t, expected, input)
	signer := &Signer{authority: "authority", key: key}
	require.NoError(t, signer.SignDestinationAuthentication(statement))
	require.Equal(t, ed25519.Sign(key, expected), statement.Signature)
	verifier := &Verifier{authority: "authority", key: key.Public()}
	require.NoError(t, verifier.VerifyDestinationAuthentication(statement, request))
	receipt := &data.RawPacketReceipt{Identity: request.Identity}
	require.NoError(t, signer.Sign(receipt))
	statement.Signature = bytes.Clone(receipt.Signature)
	require.Error(t, verifier.VerifyDestinationAuthentication(statement, request), "legacy receipt signature is not destination authentication")
	require.NoError(t, signer.SignDestinationAuthentication(statement))
	receipt.Signature = bytes.Clone(statement.Signature)
	require.Error(t, verifier.Verify(receipt, request.Identity, nil), "authentication signature is not custody or readiness")
}

func TestDestinationAuthenticationUnavailableOnLegacyService(t *testing.T) {
	// An old authority has no implementation of the additive method. Its explicit
	// Unimplemented result cannot be confused with a signed grant or denial.
	listener := bufconn.Listen(128 << 10)
	server := grpc.NewServer()
	data.RegisterReliablePacketServiceServer(server, &data.UnimplementedReliablePacketServiceServer{})
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-done) })
	conn, err := grpc.NewClient("passthrough:///legacy", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	reply, err := data.NewReliablePacketServiceClient(conn).AuthenticateDestination(t.Context(), destinationAuthRequest())
	require.Nil(t, reply)
	require.Equal(t, codes.Unimplemented, status.Code(err))
}
