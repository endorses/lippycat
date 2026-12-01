//go:build processor || tap || all

package processor

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Signal when the authenticated registration starts waiting on cancellation.
// This lets the test release central registration after the far relay is waiting.
type observeRegistrationWait struct {
	context.Context
	onWait func()
}

func (c observeRegistrationWait) Done() <-chan struct{} {
	c.onWait()
	return c.Context.Done()
}

func TestReliableOfflineTCPFragmentRelayColdStart(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	pki := newRelayTestPKI(t)
	centralStarted, release := make(chan struct{}), make(chan struct{})
	started := sync.OnceFunc(func() { close(centralStarted) })
	releaseCentral := sync.OnceFunc(func() { close(release) })
	defer releaseCentral()
	_, centralAddr, _ := rawDestinationAuthority(t, pki, grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if info.FullMethod == management.ManagementService_RegisterProcessor_FullMethodName {
			started()
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return handler(ctx, req)
	}))

	pair, cert, key := pki.identity(t, "relay")
	near, err := newTestProcessor(t, Config{
		ProcessorID: "relay", ListenAddr: "127.0.0.1:0", UpstreamAddr: centralAddr,
		TLSEnabled: true, TLSClientAuth: true, TLSCertFile: cert, TLSKeyFile: key, TLSCAFile: pki.caFile,
	})
	require.NoError(t, err)
	waiting, serverResult := make(chan struct{}, 1), make(chan error, 1)
	addr := serveRelayTestProcessor(t, near, pair, pki.pool, grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if registration, ok := req.(*management.ProcessorRegistration); ok && registration.ReliableOfflineTcpOriginalsV2 {
			ctx = observeRegistrationWait{ctx, sync.OnceFunc(func() { waiting <- struct{}{} })}
			reply, err := handler(ctx, req)
			serverResult <- err
			return reply, err
		}
		return handler(ctx, req)
	}))
	require.NoError(t, near.upstreamManager.Start())
	select {
	case <-centralStarted:
	case <-ctx.Done():
		t.Fatal("near relay did not reach central registration")
	}

	register := func(id string, v2 bool) func(context.Context) (*management.ProcessorRegistrationResponse, error) {
		client := management.NewManagementServiceClient(rawDestinationConnection(t, pki, addr, id))
		offer := &management.ProcessorRegistration{
			ProcessorId: id, ListenAddress: "127.0.0.1:1",
			RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile,
			OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion, PacketStreamRegistrationVersion: streamregistration.Version,
			ReliableOfflineTcpOriginalsVersion: packetwire.OfflineTCPOriginalsVersion, ReliableOfflineTcpOriginalsV2: v2,
		}
		return func(ctx context.Context) (*management.ProcessorRegistrationResponse, error) {
			return client.RegisterProcessor(ctx, offer)
		}
	}
	base, err := register("base-only", false)(ctx)
	require.NoError(t, err)
	require.True(t, base.Accepted)
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, base.ReliableOfflineTcpOriginalsVersion)
	require.False(t, base.ReliableOfflineTcpOriginalsV2)

	beginV2Registration := func(id string, waitCtx context.Context) func() (*management.ProcessorRegistrationResponse, error) {
		t.Helper()
		call := register(id, true)
		var reply *management.ProcessorRegistrationResponse
		var err error
		done := make(chan struct{})
		go func() {
			defer close(done)
			reply, err = call(waitCtx)
		}()
		select {
		case <-waiting:
		case err := <-serverResult:
			t.Fatalf("%s registration returned before the central route was ready: %v", id, err)
		case <-ctx.Done():
			t.Fatal("far relay did not enter registration")
		}
		require.Nil(t, near.downstreamManager.Get(id))
		return func() (*management.ProcessorRegistrationResponse, error) {
			t.Helper()
			// Client cancellation can return before the server observes it.
			// Join the handler before inspecting the downstream registry.
			select {
			case <-serverResult:
			case <-ctx.Done():
				t.Fatal("registration handler did not finish")
			}
			<-done
			return reply, err
		}
	}
	waitCtx, stop := context.WithCancel(ctx)
	defer stop()
	canceled := beginV2Registration("canceled", waitCtx)
	stop()
	_, err = canceled()
	require.Equal(t, codes.Canceled, status.Code(err))
	require.Nil(t, near.downstreamManager.Get("canceled"))

	far := beginV2Registration("far", ctx)
	releaseCentral()
	reply, err := far()
	require.NoError(t, err)
	require.True(t, reply.Accepted)
	require.True(t, reply.ReliableOfflineTcpOriginalsV2)
	require.True(t, near.downstreamManager.Get("far").GetForwardingContract().ReliableOfflineTCPOriginalsV2)
}
