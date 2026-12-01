package upstream

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func TestInitialPacketRouteWaitsForHealthySecondary(t *testing.T) {
	first, _ := startCandidate(t, &candidateService{registration: &management.ProcessorRegistrationResponse{Error: "refused"}})
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	server := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if info.FullMethod == management.ManagementService_RegisterProcessor_FullMethodName {
			select {
			case entered <- struct{}{}:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return handler(ctx, req)
	}))
	second := &candidateService{}
	management.RegisterManagementServiceServer(server, second)
	data.RegisterDataServiceServer(server, second)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() {
		if err := server.Serve(listener); err != nil {
			t.Logf("secondary test server ended: %v", err)
		}
	}()
	t.Cleanup(server.Stop)

	cfg := fastFailover()
	cfg.AttemptTimeout = 5 * time.Second
	secondAddress := listener.Addr().String()
	m := NewManager(Config{Endpoints: []failover.Endpoint{{Address: first}, {Address: secondAddress}}, Failover: cfg, ProcessorID: "relay", ListenAddress: "localhost:55555"}, nil)
	t.Cleanup(m.Disconnect)
	require.NoError(t, m.Start())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("secondary registration did not begin")
	}

	waitCtx, stopWaiting := context.WithTimeout(ctx, 50*time.Millisecond)
	defer stopWaiting()
	require.ErrorIs(t, m.WaitInitialPacketRoute(waitCtx), context.DeadlineExceeded)
	close(release)
	require.NoError(t, m.WaitInitialPacketRoute(ctx))
	require.True(t, m.IsConnected())
	require.Equal(t, secondAddress, m.ActiveAddress())
}

func TestInitialPacketRouteReportsShutdownAfterConnection(t *testing.T) {
	address, _ := startCandidate(t, &candidateService{})
	m := NewManager(Config{Address: address, Failover: fastFailover(), ProcessorID: "relay", ListenAddress: "localhost:55555"}, nil)
	require.NoError(t, m.Start())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := m.WaitInitialPacketRoute(ctx)
	m.Disconnect()
	require.NoError(t, err)
	for range 32 {
		require.ErrorIs(t, m.WaitInitialPacketRoute(ctx), context.Canceled)
	}
}

func TestInitialPacketRouteCompletesWhenAllCandidatesRefuse(t *testing.T) {
	first := &candidateService{registration: &management.ProcessorRegistrationResponse{Error: "refused"}}
	second := &candidateService{registration: &management.ProcessorRegistrationResponse{Error: "refused"}}
	firstAddress, _ := startCandidate(t, first)
	secondAddress, _ := startCandidate(t, second)
	m := NewManager(Config{Endpoints: []failover.Endpoint{{Address: firstAddress}, {Address: secondAddress}}, Failover: fastFailover(), ProcessorID: "relay", ListenAddress: "localhost:55555"}, nil)
	t.Cleanup(m.Disconnect)
	require.NoError(t, m.Start())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	require.NoError(t, m.WaitInitialPacketRoute(ctx))
	require.Positive(t, first.registrations.Load())
	require.Positive(t, second.registrations.Load())
	require.False(t, m.IsConnected())
	require.Empty(t, m.ActiveAddress())
}
