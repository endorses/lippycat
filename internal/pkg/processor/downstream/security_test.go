package downstream

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/grpcpool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func TestDownstreamSecurityRejectsRegistrationBeforeMutation(t *testing.T) {
	for _, tc := range []struct {
		production     string
		insecure, skip bool
	}{
		{"TRUE", true, false}, {"SECRET-invalid", false, false}, {"TRUE", false, true},
	} {
		t.Run(tc.production, func(t *testing.T) {
			t.Setenv("LIPPYCAT_PRODUCTION", "")
			manager := NewManager(tc.insecure, "", "", "", tc.skip, "")
			t.Cleanup(func() { manager.Shutdown(time.Second) })
			original := &ProcessorInfo{ProcessorID: "existing", ListenAddress: "old:1", Version: "old", LastSeen: time.Unix(1, 0), PacketGeneration: 7, ForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS}
			manager.downstreams[original.ProcessorID] = original
			t.Setenv("LIPPYCAT_PRODUCTION", tc.production)
			for _, id := range []string{"new", "existing"} {
				err := manager.Register(id, "127.0.0.1:1", "new", ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_EVENTS})
				require.ErrorContains(t, err, "LIPPYCAT_PRODUCTION")
				require.NotContains(t, err.Error(), "SECRET")
			}
			require.Len(t, manager.downstreams, 1)
			require.Same(t, original, manager.downstreams["existing"])
			require.Equal(t, "old:1", original.ListenAddress)
			require.Equal(t, "old", original.Version)
			require.Equal(t, time.Unix(1, 0), original.LastSeen)
			require.Equal(t, uint64(7), original.GetForwardingContract().PacketGeneration)
			require.Zero(t, manager.GetPoolStats().TotalConnections)
		})
	}
}

func TestDownstreamSecurityRechecksTopologyAndForwarding(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	manager := NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { manager.Shutdown(time.Second) })
	proc := &ProcessorInfo{ProcessorID: "child"}
	manager.downstreams[proc.ProcessorID] = proc
	t.Setenv("LIPPYCAT_PRODUCTION", "TRUE")
	for _, call := range []func() error{
		func() error { return manager.SubscribeToDownstream(proc) },
		func() error { return manager.reconnectTopologyStream(proc) },
		func() error {
			_, err := manager.GetTopology(context.Background(), "parent", 0, "", nil, 0, nil)
			return err
		},
		func() error {
			_, err := manager.ForwardUpdateFilter(context.Background(), "child", &management.ProcessorFilterRequest{}, nil, "parent")
			return err
		},
		func() error {
			_, err := manager.ForwardDeleteFilter(context.Background(), "child", &management.ProcessorFilterDeleteRequest{}, nil, "parent")
			return err
		},
		func() error {
			_, err := manager.ForwardGetFilters(context.Background(), "child", &management.ProcessorFilterQuery{}, nil, "parent")
			return err
		},
	} {
		require.ErrorContains(t, call(), "plaintext")
	}
	require.Nil(t, proc.TopologyCancel)
	require.Nil(t, proc.TopologyUpdateChan)
}

type securityTopologyServer struct {
	management.UnimplementedManagementServiceServer
	calls atomic.Int32
}

func (s *securityTopologyServer) GetTopology(context.Context, *management.TopologyRequest) (*management.TopologyResponse, error) {
	s.calls.Add(1)
	return &management.TopologyResponse{}, nil
}

func TestDownstreamSecurityCachedRPCRechecksProduction(t *testing.T) {
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	service := &securityTopologyServer{}
	management.RegisterManagementServiceServer(server, service)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-done) })
	manager := NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { manager.Shutdown(time.Second) })
	opts, err := manager.dialOptions()
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := grpcpool.Get(manager.connPool, ctx, listener.Addr().String(), opts...)
	require.NoError(t, err)
	defer grpcpool.Release(manager.connPool, listener.Addr().String())
	proc := &ProcessorInfo{client: management.NewManagementServiceClient(conn)}
	_, err = proc.GetClient().GetTopology(ctx, &management.TopologyRequest{})
	require.NoError(t, err)
	require.Equal(t, int32(1), service.calls.Load())
	t.Setenv("LIPPYCAT_PRODUCTION", "TRUE")
	_, err = proc.GetClient().GetTopology(ctx, &management.TopologyRequest{})
	require.ErrorContains(t, err, "plaintext")
	require.Equal(t, int32(1), service.calls.Load(), "cached raw client must not bypass current policy")
	t.Setenv("LIPPYCAT_PRODUCTION", "")
	_, err = proc.GetClient().GetTopology(ctx, &management.TopologyRequest{})
	require.NoError(t, err)
	require.Equal(t, int32(2), service.calls.Load())
}
