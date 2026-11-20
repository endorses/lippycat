//go:build all

package hunter

import (
	"bytes"
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/destinationaccess"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

type packetAccessAuthenticationService struct {
	data.UnimplementedReliablePacketServiceServer
	signer            *packetreceipt.Signer
	decision          data.RawDestinationAuthDecision
	rpcError          error
	previousChallenge []byte
}

func (s *packetAccessAuthenticationService) AuthenticateDestination(_ context.Context, request *data.RawDestinationAuthRequest) (*data.RawDestinationAuthStatement, error) {
	if s.rpcError != nil {
		return nil, s.rpcError
	}
	if err := packetreceipt.ValidateDestinationAuthRequest(request); err != nil {
		return nil, err
	}
	if bytes.Equal(s.previousChallenge, request.Challenge) {
		return nil, errors.New("reused destination challenge")
	}
	s.previousChallenge = bytes.Clone(request.Challenge)
	statement := &data.RawDestinationAuthStatement{Version: packetreceipt.DestinationAuthenticationVersion, Identity: proto.Clone(request.Identity).(*data.RawPacketIdentity), Challenge: bytes.Clone(request.Challenge), Decision: s.decision}
	if err := s.signer.SignDestinationAuthentication(statement); err != nil {
		return nil, err
	}
	return statement, nil
}

type packetAccessIdentityStream struct {
	data.DataService_StreamPacketsClient
	identity *data.RawPacketIdentity
}

func (s packetAccessIdentityStream) DestinationAuthenticationIdentity() *data.RawPacketIdentity {
	return proto.Clone(s.identity).(*data.RawPacketIdentity)
}

func packetAccessIdentity(id packetspool.Identity) *data.RawPacketIdentity {
	return &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}
}

func packetAccessOwnerFixture(t *testing.T, intent destinationaccess.Intent, blocked bool) (*Hunter, *packetspool.Spool, *packetAccessAuthenticationService, *grpc.ClientConn) {
	t.Helper()
	_, certificate, key, _ := rawIntegrationCertificate(t)
	signer, err := packetreceipt.LoadSigner("central", certificate, key)
	require.NoError(t, err)
	verifier, err := packetreceipt.LoadVerifier("central", certificate)
	require.NoError(t, err)
	cfg := packetspool.Config{Directory: filepath.Join(t.TempDir(), "raw"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private}
	require.NoError(t, packetspool.Initialize(cfg))
	spool, err := packetspool.Open(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	if blocked {
		require.NoError(t, spool.BlockDestination(destinationaccess.ReasonOperatorBlock))
		require.NoError(t, spool.Close())
		spool, err = packetspool.Open(cfg)
		require.NoError(t, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	h := &Hunter{ctx: ctx, cancel: cancel, config: Config{PacketDestinationAccess: intent}, packetSpool: spool, packetReceiptVerifier: verifier}
	require.NoError(t, h.initializePacketDestinationAccess(spool))
	service := &packetAccessAuthenticationService{signer: signer, decision: data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_GRANTED}
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	data.RegisterReliablePacketServiceServer(server, service)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	conn, err := grpc.NewClient("passthrough:///packet-access-owner", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, conn.Close())
		server.Stop()
		require.NoError(t, listener.Close())
		require.NoError(t, <-done)
	})
	return h, spool, service, conn
}

func packetAccessAttempt(t *testing.T, h *Hunter, spool *packetspool.Spool) connection.PacketAccessAttempt {
	t.Helper()
	attempt, err := h.preparePacketAccess(packetAccessIdentityStream{identity: packetAccessIdentity(spool.Identity())})
	require.NoError(t, err)
	return attempt
}

func authenticatePacketOwner(t *testing.T, attempt connection.PacketAccessAttempt, conn *grpc.ClientConn) destinationaccess.Reason {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	reason, err := attempt.Authenticate(ctx, conn)
	require.NoError(t, err)
	return reason
}

func TestPacketAccessStartupEnableRequiresExplicitIntentAndFreshGrant(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(map[bool]string{false: "omitted", true: "explicit_enabled"}[explicit], func(t *testing.T) {
			h, spool, _, conn := packetAccessOwnerFixture(t, destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: explicit}, true)
			before := spool.Status()
			require.False(t, h.packetDestinationProductionAllowed())
			attempt := packetAccessAttempt(t, h, spool)
			require.Error(t, attempt.Accepted(), "readiness alone is not a fresh grant")
			require.Equal(t, before.DestinationAccess, spool.Status().DestinationAccess)
			require.Empty(t, authenticatePacketOwner(t, attempt, conn))
			require.NoError(t, attempt.Accepted())
			after := spool.Status()
			require.Equal(t, before.Identity, after.Identity)
			require.Equal(t, before.LastSequence, after.LastSequence)
			require.Equal(t, before.AckedSequence, after.AckedSequence)
			if explicit {
				require.True(t, h.packetDestinationProductionAllowed())
				require.Equal(t, destinationaccess.Enabled, after.DestinationAccess.Mode)
			} else {
				require.False(t, h.packetDestinationProductionAllowed())
				require.Equal(t, before.DestinationAccess, after.DestinationAccess)
			}
		})
	}
}

func TestPacketAccessExplicitBlockAndImmutableEnableTarget(t *testing.T) {
	h, spool, _, conn := packetAccessOwnerFixture(t, destinationaccess.Intent{Mode: destinationaccess.Blocked, Explicit: true}, false)
	require.Equal(t, destinationaccess.ReasonOperatorBlock, spool.Status().DestinationAccess.Reason)
	require.Nil(t, h.packetDestinationAccess.enableTarget)
	attempt := packetAccessAttempt(t, h, spool)
	require.Empty(t, authenticatePacketOwner(t, attempt, conn))
	require.NoError(t, attempt.Accepted())
	require.False(t, h.packetDestinationProductionAllowed())

	h, spool, _, conn = packetAccessOwnerFixture(t, destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}, true)
	first := packetAccessAttempt(t, h, spool)
	require.Empty(t, authenticatePacketOwner(t, first, conn))
	target := *h.packetDestinationAccess.enableTarget
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonPermissionDenied))
	later := spool.Status().DestinationAccess
	require.NoError(t, first.Accepted())
	require.Equal(t, later, spool.Status().DestinationAccess)
	second := packetAccessAttempt(t, h, spool)
	require.Empty(t, authenticatePacketOwner(t, second, conn))
	require.NoError(t, second.Accepted())
	require.Equal(t, target, *h.packetDestinationAccess.enableTarget)
	require.Equal(t, later, spool.Status().DestinationAccess)
	require.False(t, h.packetDestinationProductionAllowed())
}

func TestPacketAccessSignedRejectionStopsProductionWithoutChangingCustody(t *testing.T) {
	h, spool, service, conn := packetAccessOwnerFixture(t, destinationaccess.Intent{}, false)
	_, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("retained")}}})
	require.NoError(t, err)
	before := spool.Status()
	service.decision = data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_PERMISSION_DENIED
	attempt := packetAccessAttempt(t, h, spool)
	require.Error(t, attempt.Rejected(destinationaccess.ReasonPermissionDenied), "bare status cannot establish denial")
	require.True(t, h.packetDestinationProductionAllowed())
	reason := authenticatePacketOwner(t, attempt, conn)
	require.Equal(t, destinationaccess.ReasonPermissionDenied, reason)
	require.NoError(t, attempt.Rejected(reason))
	require.True(t, h.packetDestinationAccess.denied.Load())
	require.False(t, h.packetDestinationProductionAllowed())
	after := spool.Status()
	require.Equal(t, before.Identity, after.Identity)
	require.Equal(t, before.PendingRecords, after.PendingRecords)
	require.Equal(t, before.LastSequence, after.LastSequence)
	require.Equal(t, before.AckedSequence, after.AckedSequence)
	require.Equal(t, destinationaccess.ReasonPermissionDenied, after.DestinationAccess.Reason)
	// Even a separate, explicitly authenticated enable cannot erase this run's
	// denial latch; restarting creates the next startup intent owner.
	require.NoError(t, spool.EnableDestinationAfterAuthentication(after.Identity, after.DestinationAccess))
	require.False(t, h.packetDestinationProductionAllowed())
}

func TestPacketAccessOldPeerCompatibilityCannotClearStartupBlock(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		t.Run(map[bool]string{false: "omitted", true: "explicit_enabled"}[explicit], func(t *testing.T) {
			h, spool, service, conn := packetAccessOwnerFixture(t, destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: explicit}, true)
			service.rpcError = status.Error(codes.Unimplemented, "old peer")
			before := spool.Status()
			attempt := packetAccessAttempt(t, h, spool)
			_, err := attempt.Authenticate(t.Context(), conn)
			if explicit {
				require.Equal(t, codes.Unimplemented, status.Code(err))
				require.Error(t, attempt.Accepted())
			} else {
				require.NoError(t, err)
				require.NoError(t, attempt.Accepted())
			}
			require.Equal(t, before.DestinationAccess, spool.Status().DestinationAccess)
			require.False(t, h.packetDestinationProductionAllowed())
			require.False(t, h.packetDestinationAccess.denied.Load())
		})
	}
}

func TestPacketAccessStaleEpochCannotEnableBlockOrPoisonSuccessor(t *testing.T) {
	for _, decision := range []data.RawDestinationAuthDecision{data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_GRANTED, data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_AUTHENTICATION_REJECTED} {
		t.Run(decision.String(), func(t *testing.T) {
			h, spool, service, conn := packetAccessOwnerFixture(t, destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}, true)
			service.decision = decision
			attempt := packetAccessAttempt(t, h, spool)
			reason := authenticatePacketOwner(t, attempt, conn)
			require.NoError(t, spool.RotateCaptureEpoch(t.Context(), "successor-epoch"))
			before := spool.Status()
			if reason == "" {
				require.ErrorIs(t, attempt.Accepted(), packetspool.ErrIdentity)
			} else {
				require.ErrorIs(t, attempt.Rejected(reason), packetspool.ErrIdentity)
			}
			require.Equal(t, before, spool.Status())
			require.False(t, h.packetDestinationAccess.denied.Load())
			service.decision = data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_GRANTED
			next := packetAccessAttempt(t, h, spool)
			require.Empty(t, authenticatePacketOwner(t, next, conn))
			require.NoError(t, next.Accepted())
			require.Equal(t, before.DestinationAccess, spool.Status().DestinationAccess, "a new epoch cannot renew the old startup target")
			require.False(t, h.packetDestinationProductionAllowed())
		})
	}
}

func TestPacketAccessTransportErrorsCannotPublishOrReleaseProduction(t *testing.T) {
	for _, code := range []codes.Code{codes.PermissionDenied, codes.Unauthenticated, codes.Unavailable} {
		t.Run(code.String(), func(t *testing.T) {
			h, spool, service, conn := packetAccessOwnerFixture(t, destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}, true)
			service.rpcError = status.Error(code, "unverified transport error")
			before := spool.Status()
			attempt := packetAccessAttempt(t, h, spool)
			_, err := attempt.Authenticate(t.Context(), conn)
			require.Equal(t, code, status.Code(err))
			require.Error(t, attempt.Accepted())
			require.Error(t, attempt.Rejected(destinationaccess.ReasonPermissionDenied))
			require.Equal(t, before, spool.Status())
			require.False(t, h.packetDestinationAccess.denied.Load())
		})
	}
}

func TestPacketAccessSignedDenialStoreFailureKeepsLocalProductionClosed(t *testing.T) {
	h, spool, service, conn := packetAccessOwnerFixture(t, destinationaccess.Intent{}, false)
	service.decision = data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_AUTHENTICATION_REJECTED
	attempt := packetAccessAttempt(t, h, spool)
	reason := authenticatePacketOwner(t, attempt, conn)
	require.NoError(t, spool.Close())
	require.ErrorIs(t, attempt.Rejected(reason), packetspool.ErrClosed)
	require.True(t, h.packetDestinationAccess.denied.Load(), "failed durable publication must retain the local block")
	require.False(t, h.packetDestinationProductionAllowed())
	require.ErrorIs(t, h.terminalError(), packetspool.ErrClosed)
}

func TestPacketAccessOldPeerPreservesOrdinaryEnabledCompatibility(t *testing.T) {
	h, spool, service, conn := packetAccessOwnerFixture(t, destinationaccess.Intent{}, false)
	service.rpcError = status.Error(codes.Unimplemented, "old peer")
	attempt := packetAccessAttempt(t, h, spool)
	require.Empty(t, authenticatePacketOwner(t, attempt, conn))
	require.NoError(t, attempt.Accepted())
	require.True(t, h.packetDestinationProductionAllowed())
	require.False(t, spool.Status().DestinationAccessPresent, "compatibility readiness must not manufacture a durable authentication decision")
}

func TestPacketAccessLaterReblockCannotDowngradeExplicitEnableToLegacy(t *testing.T) {
	h, spool, service, conn := packetAccessOwnerFixture(t, destinationaccess.Intent{Mode: destinationaccess.Enabled, Explicit: true}, true)
	require.NoError(t, spool.BlockDestination(destinationaccess.ReasonPermissionDenied))
	before := spool.Status().DestinationAccess
	service.rpcError = status.Error(codes.Unimplemented, "old peer")
	attempt := packetAccessAttempt(t, h, spool)
	_, err := attempt.Authenticate(t.Context(), conn)
	require.Equal(t, codes.Unimplemented, status.Code(err))
	require.Error(t, attempt.Accepted())
	require.Equal(t, before, spool.Status().DestinationAccess)
	require.False(t, h.packetDestinationProductionAllowed())
}
