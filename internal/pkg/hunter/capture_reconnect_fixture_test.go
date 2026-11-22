//go:build all

package hunter

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

// Disconnect the actual accepted TCP transport while retaining the listening
// server and its unchanged policy. No forwarding manager is replaced by tests.
type reconnectTestListener struct {
	net.Listener
	mu        sync.Mutex
	accepted  []net.Conn
	disrupted int
}

func (l *reconnectTestListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.accepted = append(l.accepted, c)
		l.mu.Unlock()
	}
	return c, err
}

func (l *reconnectTestListener) disconnect(t *testing.T) {
	t.Helper()
	l.mu.Lock()
	connections := append([]net.Conn(nil), l.accepted[l.disrupted:]...)
	l.disrupted = len(l.accepted)
	l.mu.Unlock()
	require.NotEmpty(t, connections, "the test must interrupt a real accepted transport")
	for _, conn := range connections {
		if err := conn.Close(); !errors.Is(err, net.ErrClosed) {
			require.NoError(t, err)
		}
	}
}

type nativeReconnectPeer struct {
	initializationBarrierPeer
	rules         []*management.Filter
	registrations atomic.Uint32
	streams       atomic.Uint32
	ready         chan uint32
	batches       chan *data.PacketBatch
}

func (p *nativeReconnectPeer) RegisterHunter(_ context.Context, r *management.HunterRegistration) (*management.RegistrationResponse, error) {
	p.registrations.Add(1)
	return &management.RegistrationResponse{Accepted: true, AssignedId: r.HunterId, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS, Filters: p.rules}, nil
}

func (p *nativeReconnectPeer) StreamPackets(stream grpc.BidiStreamingServer[data.PacketBatch, data.StreamControl]) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	if len(first.Packets) != 0 {
		return errors.New("native reconnect fixture expected readiness probe")
	}
	if err := stream.Send(&data.StreamControl{FlowControl: data.FlowControl_FLOW_CONTINUE}); err != nil {
		return err
	}
	generation := p.streams.Add(1)
	select {
	case p.ready <- generation:
	case <-stream.Context().Done():
		return stream.Context().Err()
	}
	for {
		batch, err := stream.Recv()
		if err != nil {
			return err
		}
		if len(batch.Packets) == 0 {
			continue
		}
		select {
		case p.batches <- proto.Clone(batch).(*data.PacketBatch):
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
}

type nativeReconnectFixture struct {
	t        *testing.T
	h        *Hunter
	peer     *nativeReconnectPeer
	listener *reconnectTestListener
	ctx      context.Context
	cancel   context.CancelFunc
	result   <-chan error
	stop     func()
}

func startNativeReconnect(t *testing.T, config Config, rules []*management.Filter, factory CaptureProtocolPassFactory) *nativeReconnectFixture {
	t.Helper()
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	r := &nativeReconnectFixture{t: t, listener: &reconnectTestListener{Listener: listener}}
	r.peer = &nativeReconnectPeer{rules: rules, ready: make(chan uint32, 8), batches: make(chan *data.PacketBatch, 128)}
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
	management.RegisterManagementServiceServer(server, r.peer)
	data.RegisterDataServiceServer(server, r.peer)
	served := make(chan error, 1)
	go func() { served <- server.Serve(r.listener) }()
	t.Cleanup(func() {
		server.Stop()
		if err := <-served; !errors.Is(err, grpc.ErrServerStopped) {
			require.NoError(t, err)
		}
	})
	if config.HunterID == "" {
		config.HunterID = "native-reconnect"
	}
	config.ProcessorAddr = listener.Addr().String()
	config.CaptureInterfaces = emptyPathCaptureInterfaces(t)
	config.BufferSize, config.BatchSize, config.BatchTimeout = 64, 1, time.Millisecond
	config.TLSEnabled, config.TLSCAFile, config.TLSCertFile, config.TLSKeyFile = true, certificate, certificate, key
	config.Failover = failover.Config{AttemptTimeout: 5 * time.Second, ReconnectAttempts: 0, RetryInitial: time.Millisecond, RetryMax: time.Millisecond}
	r.ctx, r.cancel = context.WithCancel(t.Context())
	prepared := make(chan *Hunter, 1)
	result := make(chan error, 1)
	r.result = result
	go func() {
		result <- RunConfigured(r.ctx, config, Preparation{Setup: func(_ context.Context, lifetime context.Context, h *Hunter) (func() error, error) {
			if factory != nil {
				if err := h.ConfigureCaptureProtocolPass(lifetime, factory); err != nil {
					return nil, err
				}
			}
			if err := h.captureManager.PrepareBuffer(); err != nil {
				return nil, err
			}
			prepared <- h
			return nil, nil
		}})
	}()
	select {
	case r.h = <-prepared:
	case err := <-result:
		r.cancel()
		t.Fatalf("native reconnect setup failed: %v", err)
	case <-time.After(5 * time.Second):
		r.cancel()
		t.Fatal("native reconnect setup did not finish")
	}
	r.stop = sync.OnceFunc(func() {
		r.cancel()
		select {
		case err := <-r.result:
			require.NoError(t, err)
		case <-time.After(15 * time.Second):
			t.Error("native reconnect run did not join")
		}
		require.NoError(t, r.h.Close())
	})
	t.Cleanup(r.stop)
	r.waitReady(1)
	return r
}

func (r *nativeReconnectFixture) waitReady(want uint32) {
	r.t.Helper()
	select {
	case got := <-r.peer.ready:
		require.Equal(r.t, want, got)
	case <-time.After(5 * time.Second):
		r.t.Fatal("native reconnect peer did not complete real stream readiness")
	}
	ctx, cancel := context.WithTimeout(r.ctx, 5*time.Second)
	defer cancel()
	_, err := r.h.connectionManager.WaitAcceptedMode(ctx)
	require.NoError(r.t, err)
	require.Eventually(r.t, func() bool { return r.h.captureManager.ActiveCaptureEpoch() != "" }, 5*time.Second, time.Millisecond,
		"the actual source must publish its capture epoch before fixture ingress")
}

func (r *nativeReconnectFixture) send(originals ...capture.PacketInfo) {
	r.t.Helper()
	for _, original := range originals {
		packet := gopacket.NewPacket(append([]byte(nil), original.Packet.Data()...), original.LinkType, gopacket.Default)
		packet.Metadata().CaptureInfo = original.Packet.Metadata().CaptureInfo
		packet.Metadata().Truncated = original.Packet.Metadata().Truncated
		info := capture.PacketInfo{Packet: packet, LinkType: original.LinkType, Interface: original.Interface,
			ObservationTime: packet.Metadata().Timestamp, ObservationTimeKnown: true}
		scope, err := observationscope.New(observationscope.Facts{NodeID: r.h.config.HunterID, CaptureEpoch: r.h.captureManager.ActiveCaptureEpoch(), InterfaceName: info.Interface})
		require.NoError(r.t, err)
		info.ObservationScope = scope
		capture.StampObservationScope(packet, scope)
		require.True(r.t, r.h.captureManager.GetPacketBuffer().SendBlocking(info))
	}
}

func (r *nativeReconnectFixture) receive(n int) []*data.CapturedPacket {
	r.t.Helper()
	var packets []*data.CapturedPacket
	for len(packets) < n {
		select {
		case batch := <-r.peer.batches:
			packets = append(packets, batch.Packets...)
		case <-time.After(5 * time.Second):
			r.t.Fatalf("native reconnect output incomplete: received %d of %d originals", len(packets), n)
		}
	}
	require.Len(r.t, packets, n)
	return packets
}

func (r *nativeReconnectFixture) reconnect() {
	r.t.Helper()
	old := r.h.connectionManager.GetForwardingManager()
	processor := r.h.packetProcessor
	epoch := r.h.captureManager.ActiveCaptureEpoch()
	counters := r.h.statsCollector.ToProto(0).CounterEpoch
	streams := r.peer.streams.Load()
	r.listener.disconnect(r.t)
	r.waitReady(streams + 1)
	require.Eventually(r.t, func() bool {
		next := r.h.connectionManager.GetForwardingManager()
		return next != nil && next != old
	}, 5*time.Second, time.Millisecond, "the actual successor forwarding owner must publish")
	require.Same(r.t, processor, r.h.packetProcessor)
	require.NotEmpty(r.t, epoch)
	require.Equal(r.t, epoch, r.h.captureManager.ActiveCaptureEpoch())
	require.NotEmpty(r.t, counters)
	require.Equal(r.t, counters, r.h.statsCollector.ToProto(0).CounterEpoch)
}

func (r *nativeReconnectFixture) restartCapture() time.Time {
	r.t.Helper()
	epoch := r.h.captureManager.ActiveCaptureEpoch()
	require.NoError(r.t, r.h.captureManager.Restart(r.h.filterManager.GetFilters()))
	require.NotEqual(r.t, epoch, r.h.captureManager.ActiveCaptureEpoch())
	boundary := r.h.captureManager.CaptureBoundary()
	require.False(r.t, boundary.IsZero())
	return boundary
}
