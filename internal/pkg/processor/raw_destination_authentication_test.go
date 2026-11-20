//go:build processor || tap || all

package processor

import (
	"bytes"
	"context"
	"crypto/tls"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func rawDestinationRequest() *data.RawDestinationAuthRequest {
	return &data.RawDestinationAuthRequest{SupportedVersions: []uint32{1}, Identity: &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "retained-session", CaptureEpoch: "capture-epoch", DestinationId: "authority", AckScope: "central"}, Challenge: bytes.Repeat([]byte{1}, 32)}
}

func rawDestinationAuthority(t *testing.T, pki relayTestPKI, options ...grpc.ServerOption) (*Processor, string, *packetreceipt.Verifier) {
	t.Helper()
	pair, certificate, key := pki.identity(t, "authority")
	store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: "authority", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxRecords: 16, MaxSessions: 4, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(store))
	p, err := newTestProcessor(t, Config{ProcessorID: "authority", ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: certificate, TLSKeyFile: key, TLSCAFile: pki.caFile, RelayOrigins: map[string][]string{"relay": {"edge"}}, PacketCustody: PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: "authority", SigningCertificate: certificate, SigningKey: key}})
	require.NoError(t, err)
	verifier, err := packetreceipt.LoadVerifier("authority", certificate)
	require.NoError(t, err)
	return p, serveRelayTestProcessor(t, p, pair, pki.pool, options...), verifier
}

func rawDestinationConnection(t *testing.T, pki relayTestPKI, address, peerID string) *grpc.ClientConn {
	t.Helper()
	pair, _, _ := pki.identity(t, peerID)
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	return conn
}

func rawDestinationFiles(t *testing.T, directory string) map[string][]byte {
	t.Helper()
	files := make(map[string][]byte)
	require.NoError(t, filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name, err := filepath.Rel(directory, path)
		if err != nil {
			return err
		}
		files[name] = content
		return nil
	}))
	return files
}

func TestRawDestinationAuthenticationVerifiedGrantDoesNotCreateCustody(t *testing.T) {
	pki := newRelayTestPKI(t)
	p, address, verifier := rawDestinationAuthority(t, pki)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn := rawDestinationConnection(t, pki, address, "edge")
	registration, err := management.NewManagementServiceClient(conn).RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge"})
	require.NoError(t, err)
	require.True(t, registration.Accepted)
	before := rawDestinationFiles(t, p.config.PacketCustody.Store.Directory)
	request := rawDestinationRequest()
	statement, err := data.NewReliablePacketServiceClient(conn).AuthenticateDestination(ctx, request)
	require.NoError(t, err)
	require.Equal(t, data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_GRANTED, statement.Decision)
	require.NoError(t, verifier.VerifyDestinationAuthentication(statement, request))
	next := proto.Clone(request).(*data.RawDestinationAuthRequest)
	next.Challenge[0]++
	require.Error(t, verifier.VerifyDestinationAuthentication(statement, next), "a prior signed grant cannot answer a fresh challenge")
	next.Identity.AckScope = "receiver"
	statement, err = data.NewReliablePacketServiceClient(conn).AuthenticateDestination(ctx, next)
	require.NoError(t, err)
	require.NoError(t, verifier.VerifyDestinationAuthentication(statement, next))
	require.Equal(t, before, rawDestinationFiles(t, p.config.PacketCustody.Store.Directory))
	require.Zero(t, p.packetCustody.store.Stats().Sessions)
	require.Zero(t, p.packetCustody.store.Stats().HistoryRecords)
	require.Zero(t, p.packetsReceived.Load())
}

func TestRawDestinationAuthenticationRejectsUnprovenOriginsWithoutSignedDenial(t *testing.T) {
	pki := newRelayTestPKI(t)
	p, address, verifier := rawDestinationAuthority(t, pki)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	edge := rawDestinationConnection(t, pki, address, "edge")
	_, err := management.NewManagementServiceClient(edge).RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge"})
	require.NoError(t, err)
	require.NoError(t, p.downstreamManager.Register("relay", "127.0.0.1:1", "test"))
	relay := rawDestinationConnection(t, pki, address, "relay")
	other := rawDestinationConnection(t, pki, address, "other")
	before := rawDestinationFiles(t, p.config.PacketCustody.Store.Directory)
	for _, test := range []struct {
		name   string
		conn   *grpc.ClientConn
		mutate func(*data.RawDestinationAuthRequest)
		code   codes.Code
	}{
		{"wrong direct certificate", other, func(*data.RawDestinationAuthRequest) {}, codes.Unauthenticated},
		{"unregistered authenticated source", other, func(r *data.RawDestinationAuthRequest) { r.Identity.SourceId = "other" }, codes.FailedPrecondition},
		{"relay cannot impersonate direct origin", relay, func(*data.RawDestinationAuthRequest) {}, codes.Unauthenticated},
		{"undelegated victim", relay, func(r *data.RawDestinationAuthRequest) { r.RelayId = "relay"; r.Identity.SourceId = "victim" }, codes.PermissionDenied},
		{"forged relay certificate identity", relay, func(r *data.RawDestinationAuthRequest) { r.RelayId = "other-relay" }, codes.Unauthenticated},
		{"wrong destination", edge, func(r *data.RawDestinationAuthRequest) {
			r.Identity.DestinationId = "elsewhere"
			r.Identity.AckScope = "receiver"
		}, codes.FailedPrecondition},
		{"unsupported version", edge, func(r *data.RawDestinationAuthRequest) { r.SupportedVersions = []uint32{2} }, codes.Unimplemented},
		{"invalid challenge", edge, func(r *data.RawDestinationAuthRequest) { r.Challenge = make([]byte, 31) }, codes.InvalidArgument},
		{"unknown fields", edge, func(r *data.RawDestinationAuthRequest) { r.ProtoReflect().SetUnknown([]byte{0x28, 0x01}) }, codes.InvalidArgument},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := rawDestinationRequest()
			test.mutate(request)
			statement, err := data.NewReliablePacketServiceClient(test.conn).AuthenticateDestination(ctx, request)
			require.Equal(t, test.code, status.Code(err))
			require.Nil(t, statement, "an invalid claim must never acquire a signed denial")
		})
	}
	request := rawDestinationRequest()
	request.RelayId = "relay"
	statement, err := data.NewReliablePacketServiceClient(relay).AuthenticateDestination(ctx, request)
	require.NoError(t, err)
	require.NoError(t, verifier.VerifyDestinationAuthentication(statement, request))
	p.filterPolicyBlocked.Store(true)
	statement, err = data.NewReliablePacketServiceClient(edge).AuthenticateDestination(ctx, rawDestinationRequest())
	p.filterPolicyBlocked.Store(false)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Nil(t, statement, "temporary policy failure is not durable denial authority")
	require.Equal(t, before, rawDestinationFiles(t, p.config.PacketCustody.Store.Directory))
	require.Zero(t, p.packetCustody.store.Stats().Sessions)
}

func TestRawDestinationAuthenticationRelayRechecksOriginAfterUpstreamProof(t *testing.T) {
	pki := newRelayTestPKI(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var gated atomic.Bool
	authority, authorityAddress, verifier := rawDestinationAuthority(t, pki, grpc.UnaryInterceptor(func(ctx context.Context, request any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		response, err := handler(ctx, request)
		if info.FullMethod == data.ReliablePacketService_AuthenticateDestination_FullMethodName && err == nil && gated.CompareAndSwap(false, true) {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, status.FromContextError(ctx.Err()).Err()
			}
		}
		return response, err
	}))
	pair, cert, key := pki.identity(t, "relay")
	relay, err := newTestProcessor(t, Config{ProcessorID: "relay", ListenAddr: "127.0.0.1:0", UpstreamAddr: authorityAddress, TLSEnabled: true, TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: cert, TLSKeyFile: key})
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, relay, pair, pki.pool)
	require.NoError(t, relay.upstreamManager.Start())
	require.Eventually(t, relay.upstreamManager.IsConnected, 5*time.Second, time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn := rawDestinationConnection(t, pki, address, "edge")
	client := management.NewManagementServiceClient(conn)
	_, err = client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge"})
	require.NoError(t, err)
	request := rawDestinationRequest()
	before := rawDestinationFiles(t, authority.config.PacketCustody.Store.Directory)
	type result struct {
		statement *data.RawDestinationAuthStatement
		err       error
	}
	returned := make(chan result, 1)
	go func() {
		statement, err := data.NewReliablePacketServiceClient(conn).AuthenticateDestination(ctx, request)
		returned <- result{statement, err}
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("forwarded challenge did not reach authority")
	}
	_, err = client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge"})
	require.NoError(t, err)
	close(release)
	got := <-returned
	require.Equal(t, codes.FailedPrecondition, status.Code(got.err))
	require.Nil(t, got.statement, "fresh proof for an obsolete local registration must not escape")
	// The old proof did not consume a session or mutate custody. A subsequent
	// current registration can still request its own independent challenge.
	request.Challenge[0]++
	statement, err := data.NewReliablePacketServiceClient(conn).AuthenticateDestination(ctx, request)
	require.NoError(t, err)
	require.NoError(t, verifier.VerifyDestinationAuthentication(statement, request))
	require.Equal(t, data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_GRANTED, statement.Decision)
	require.Equal(t, before, rawDestinationFiles(t, authority.config.PacketCustody.Store.Directory))
	require.Zero(t, authority.packetCustody.store.Stats().Sessions)
}
