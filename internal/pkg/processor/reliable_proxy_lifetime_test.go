//go:build processor || tap || all

package processor

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Pause only after the real server transport releases its idle second Recv.
// This makes the generation join observable independently of client timing.
type idleProxyReceiveBarrier struct {
	grpc.ServerStream
	calls                       int
	waiting, unblocked, release chan struct{}
}

func (s *idleProxyReceiveBarrier) RecvMsg(message any) error {
	s.calls++
	if s.calls != 2 {
		return s.ServerStream.RecvMsg(message)
	}
	close(s.waiting)
	err := s.ServerStream.RecvMsg(message)
	close(s.unblocked)
	<-s.release
	return err
}

func startLifetimeTestRelay(t *testing.T, pki relayTestPKI, authority string, opts ...grpc.ServerOption) (*Processor, *grpc.ClientConn) {
	t.Helper()
	pair, cert, key := pki.identity(t, "relay")
	relay, err := newTestProcessor(t, Config{
		ProcessorID: "relay", ListenAddr: "127.0.0.1:0", UpstreamAddr: authority,
		TLSEnabled: true, TLSClientAuth: true, TLSCertFile: cert, TLSKeyFile: key, TLSCAFile: pki.caFile,
	})
	require.NoError(t, err)
	require.Nil(t, relay.packetCustody)
	address := serveRelayTestProcessor(t, relay, pair, pki.pool, opts...)
	require.NoError(t, relay.upstreamManager.Start())
	require.Eventually(t, relay.upstreamManager.IsConnected, 5*time.Second, time.Millisecond)
	return relay, rawDestinationConnection(t, pki, address, "edge")
}

func TestReliableCentralProxyRetiresIdleDownstreamBeforeRouteReplacement(t *testing.T) {
	pki := newRelayTestPKI(t)
	_, authority, verifier := rawDestinationAuthority(t, pki)
	barrier := &idleProxyReceiveBarrier{waiting: make(chan struct{}), unblocked: make(chan struct{}), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(barrier.release) })
	defer release()
	var first atomic.Bool
	relay, conn := startLifetimeTestRelay(t, pki, authority, grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if info.FullMethod == data.ReliablePacketService_StreamReliablePackets_FullMethodName && first.CompareAndSwap(false, true) {
			barrier.ServerStream = stream
			return handler(srv, barrier)
		}
		return handler(srv, stream)
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	reg, err := management.NewManagementServiceClient(conn).RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", PacketStreamRegistrationVersion: streamregistration.Version})
	require.NoError(t, err)
	require.True(t, reg.Accepted)
	require.EqualValues(t, streamregistration.Version, reg.PacketStreamRegistrationVersion)
	ctx = streamregistration.Packet.WithGeneration(ctx, reg.PacketStreamGeneration)
	id := rawDestinationRequest().Identity
	open := func() data.ReliablePacketService_StreamReliablePacketsClient {
		t.Helper()
		stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
		require.NoError(t, err)
		require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id}))
		ready, err := stream.Recv()
		require.NoError(t, err)
		require.NoError(t, verifier.Verify(ready.Receipt, id, nil))
		return stream
	}
	old := open()
	select {
	case <-barrier.waiting:
	case <-ctx.Done():
		t.Fatal("proxy did not enter downstream Recv")
	}
	relay.upstreamManager.MarkDisconnected()
	_, err = old.Recv()
	require.Equal(t, codes.Unavailable, status.Code(err), "the quiet downstream receives route retirement")
	select {
	case <-barrier.unblocked:
	case <-ctx.Done():
		t.Fatal("returning the handler did not release the gRPC receive")
	}
	require.False(t, relay.upstreamManager.IsConnected(), "the replacement waits for the prior worker")
	release()
	require.Eventually(t, relay.upstreamManager.IsConnected, 5*time.Second, time.Millisecond)
	current := open()
	require.NoError(t, current.CloseSend())
	_, err = current.Recv()
	require.ErrorIs(t, err, io.EOF)
}

type blockedProxyReadiness struct {
	grpc.ServerStream
	waiting, cancelled chan struct{}
}

func (s *blockedProxyReadiness) SendMsg(any) error {
	close(s.waiting)
	<-s.Context().Done()
	close(s.cancelled)
	return s.Context().Err()
}

func TestReliableCentralProxySourceRetirementCancelsPendingUpstreamReadiness(t *testing.T) {
	pki := newRelayTestPKI(t)
	waiting, cancelled := make(chan struct{}), make(chan struct{})
	_, authority, _ := rawDestinationAuthority(t, pki, grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if info.FullMethod == data.ReliablePacketService_StreamReliablePackets_FullMethodName {
			return handler(srv, &blockedProxyReadiness{ServerStream: stream, waiting: waiting, cancelled: cancelled})
		}
		return handler(srv, stream)
	}))
	relay, conn := startLifetimeTestRelay(t, pki, authority)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client := management.NewManagementServiceClient(conn)
	request := &management.HunterRegistration{HunterId: "edge", PacketStreamRegistrationVersion: streamregistration.Version}
	reg, err := client.RegisterHunter(ctx, request)
	require.NoError(t, err)
	require.True(t, reg.Accepted)
	require.Len(t, reg.PacketStreamGeneration, streamregistration.GenerationSize)
	stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(streamregistration.Packet.WithGeneration(ctx, reg.PacketStreamGeneration))
	require.NoError(t, err)
	require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: rawDestinationRequest().Identity}))
	select {
	case <-waiting:
	case <-ctx.Done():
		t.Fatal("upstream did not start readiness")
	}
	next, err := client.RegisterHunter(ctx, request)
	require.NoError(t, err)
	require.True(t, next.Accepted)
	require.NotEqual(t, reg.PacketStreamGeneration, next.PacketStreamGeneration)
	_, err = stream.Recv()
	require.Equal(t, codes.Aborted, status.Code(err))
	select {
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal("source replacement did not cancel the upstream readiness RPC")
	}
	require.True(t, relay.upstreamManager.IsConnected())
}
