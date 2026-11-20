package upstream

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

type rawDestinationAuthService struct {
	data.UnimplementedReliablePacketServiceServer
	authenticate func(context.Context, *data.RawDestinationAuthRequest) (*data.RawDestinationAuthStatement, error)
}

func (s *rawDestinationAuthService) AuthenticateDestination(ctx context.Context, request *data.RawDestinationAuthRequest) (*data.RawDestinationAuthStatement, error) {
	return s.authenticate(ctx, request)
}

func rawAuthenticationRequest() *data.RawDestinationAuthRequest {
	return &data.RawDestinationAuthRequest{SupportedVersions: []uint32{1}, Identity: &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "session", CaptureEpoch: "epoch", DestinationId: "authority", AckScope: "central"}, Challenge: make([]byte, 32)}
}

func rawAuthenticationManager(t *testing.T, service *rawDestinationAuthService) (*Manager, *connection) {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	data.RegisterReliablePacketServiceServer(server, service)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		require.NoError(t, <-done)
		require.NoError(t, listener.Close())
	})
	conn, err := grpc.NewClient("passthrough:///raw-auth", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	m := NewManager(Config{ProcessorID: "relay", Failover: failover.Config{AttemptTimeout: time.Second}}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	generation := &connection{ctx: ctx, cancel: cancel}
	generation.accepting.Store(true)
	m.conn, m.generation = conn, generation
	t.Cleanup(func() { generation.cancel(); m.cancel() })
	return m, generation
}

func TestRawAuthenticationUpstreamPreservesOpaqueAuthorityResponse(t *testing.T) {
	request := rawAuthenticationRequest()
	request.RelayId = "previous-relay"
	response := &data.RawDestinationAuthStatement{Version: 1, Identity: proto.Clone(request.Identity).(*data.RawPacketIdentity), Challenge: append([]byte(nil), request.Challenge...), Decision: data.RawDestinationAuthDecision_RAW_DESTINATION_AUTH_DECISION_PERMISSION_DENIED, AuthorityId: "authority", Signature: []byte("opaque signed authority statement")}
	var calls atomic.Int32
	m, _ := rawAuthenticationManager(t, &rawDestinationAuthService{authenticate: func(ctx context.Context, received *data.RawDestinationAuthRequest) (*data.RawDestinationAuthStatement, error) {
		calls.Add(1)
		expected := proto.Clone(request).(*data.RawDestinationAuthRequest)
		expected.RelayId = "relay"
		require.True(t, proto.Equal(expected, received), "relay may change only routing identity")
		_, deadline := ctx.Deadline()
		require.True(t, deadline)
		return response, nil
	}})
	got, err := m.AuthenticateDestination(context.Background(), request)
	require.NoError(t, err)
	require.True(t, proto.Equal(response, got), "relay cannot originate or rewrite a decision")
	require.Equal(t, "previous-relay", request.RelayId)
	require.EqualValues(t, 1, calls.Load())
	invalid := proto.Clone(request).(*data.RawDestinationAuthRequest)
	invalid.Identity.SourceId = strings.Repeat("x", packetreceipt.MaxDestinationAuthenticationRequestBytes)
	got, err = m.AuthenticateDestination(context.Background(), invalid)
	require.Error(t, err)
	require.Nil(t, got)
	require.EqualValues(t, 1, calls.Load(), "oversized request is rejected before network I/O")
}

func TestRawAuthenticationUpstreamRejectsReplacedGeneration(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	m, generation := rawAuthenticationManager(t, &rawDestinationAuthService{authenticate: func(context.Context, *data.RawDestinationAuthRequest) (*data.RawDestinationAuthStatement, error) {
		close(entered)
		<-release
		return &data.RawDestinationAuthStatement{Version: 1}, nil
	}})
	result := make(chan error, 1)
	go func() {
		response, err := m.AuthenticateDestination(context.Background(), rawAuthenticationRequest())
		if response != nil {
			result <- nil
			return
		}
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("authentication request did not enter server")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	replacement := &connection{ctx: ctx, cancel: cancel}
	replacement.accepting.Store(true)
	m.mu.Lock()
	m.generation = replacement
	m.mu.Unlock()
	close(release)
	require.ErrorContains(t, <-result, "route replaced")
	require.NoError(t, generation.ctx.Err(), "return fencing must work even before old route cancellation")
}

func TestRawAuthenticationUpstreamCancellationJoinsRPC(t *testing.T) {
	entered, exited := make(chan struct{}), make(chan struct{})
	m, generation := rawAuthenticationManager(t, &rawDestinationAuthService{authenticate: func(ctx context.Context, _ *data.RawDestinationAuthRequest) (*data.RawDestinationAuthStatement, error) {
		close(entered)
		<-ctx.Done()
		close(exited)
		return nil, status.FromContextError(ctx.Err()).Err()
	}})
	result := make(chan error, 1)
	go func() {
		_, err := m.AuthenticateDestination(context.Background(), rawAuthenticationRequest())
		result <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("authentication request did not enter server")
	}
	generation.cancel()
	require.Equal(t, codes.Canceled, status.Code(<-result))
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("retired upstream generation did not cancel its authentication RPC")
	}
}

func TestRawAuthenticationUpstreamBoundsAndUnsupportedPeer(t *testing.T) {
	for _, test := range []struct {
		name     string
		response *data.RawDestinationAuthStatement
		err      error
		code     codes.Code
	}{
		{"old peer", nil, status.Error(codes.Unimplemented, "old authority"), codes.Unimplemented},
		{"oversized response", &data.RawDestinationAuthStatement{Signature: make([]byte, packetreceipt.MaxDestinationAuthenticationStatementBytes)}, nil, codes.ResourceExhausted},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, _ := rawAuthenticationManager(t, &rawDestinationAuthService{authenticate: func(context.Context, *data.RawDestinationAuthRequest) (*data.RawDestinationAuthStatement, error) {
				return test.response, test.err
			}})
			response, err := m.AuthenticateDestination(context.Background(), rawAuthenticationRequest())
			require.Equal(t, test.code, status.Code(err))
			require.Nil(t, response)
		})
	}
}
