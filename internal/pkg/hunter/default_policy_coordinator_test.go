//go:build all

package hunter

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/failover"
	sharedfilter "github.com/endorses/lippycat/internal/pkg/filtering"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

func TestNewBestEffortHunterStagesReconnectPolicyForCoordinator(t *testing.T) {
	h, err := New(Config{HunterID: "default-coordinator", ProcessorAddr: "127.0.0.1:55555"})
	require.NoError(t, err)
	defer h.Close()
	require.Nil(t, h.packetProducer)
	require.Nil(t, h.packetSpool)
	first := &management.Filter{Id: "first", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true}
	replacement := &management.Filter{Id: "next", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.2", Enabled: true}
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{first}))
	require.NoError(t, h.filterManager.SetInitialFilters([]*management.Filter{replacement}))
	require.Equal(t, "first", h.filterManager.GetFilters()[0].Id, "default packet reconnect must stage until its producer boundary is ready")
}

func TestBestEffortHunterPolicyUsesCurrentConnectionProducer(t *testing.T) {
	peer := &initializationBarrierPeer{registration: make(chan struct{}, 1), accept: make(chan struct{}), packets: make(chan *data.PacketBatch, 4)}
	close(peer.accept)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	management.RegisterManagementServiceServer(server, peer)
	data.RegisterDataServiceServer(server, peer)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })
	h, err := New(Config{HunterID: "default-boundary", ProcessorAddr: listener.Addr().String(), CaptureInterfaces: emptyPathCaptureInterfaces(t), BufferSize: 16, BatchSize: 1, BatchTimeout: time.Millisecond, NoFilterPolicy: "allow", Failover: failover.Config{AttemptTimeout: 5 * time.Second, RetryInitial: time.Millisecond, RetryMax: time.Millisecond}})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	finished := make(chan error, 1)
	go func() { finished <- h.Start(ctx) }()
	cause := errors.New("published default replacement unavailable")
	t.Cleanup(func() { cancel(); require.ErrorIs(t, <-finished, cause); require.NoError(t, h.Close()) })
	select {
	case <-peer.registration:
	case <-time.After(5 * time.Second):
		t.Fatal("default hunter did not register")
	}
	readyCtx, readyCancel := context.WithTimeout(ctx, 5*time.Second)
	defer readyCancel()
	_, err = h.connectionManager.WaitAcceptedMode(readyCtx)
	require.NoError(t, err)
	require.Nil(t, h.packetProducer, "exercise per-connection best-effort production")
	producer := h.connectionManager.GetForwardingManager()
	require.NotNil(t, producer)
	err = h.ApplyPolicyChange(func() error { return &sharedfilter.PolicyPublicationError{Err: cause} })
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, h.ctx.Err(), context.Canceled)
	require.ErrorIs(t, producer.WithCaptureBoundary(func() error { t.Fatal("default producer escaped publication fence"); return nil }), forwarding.ErrCaptureProvenance)
}
