//go:build all

package hunter

import (
	"context"
	"crypto/tls"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/huntershutdown"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// This peer accepts the real registration/readiness exchange, then leaves the
// payload stream unread. HTTP/2 flow control, rather than a substituted Send,
// blocks the actual hunter's second whole-message handoff.
type shutdownTransportPeer struct {
	initializationBarrierPeer
	registrations atomic.Int32
	ready         chan struct{}
	release       chan struct{}
	joined        chan struct{}
	received      atomic.Int32
}

func (p *shutdownTransportPeer) RegisterHunter(ctx context.Context, r *management.HunterRegistration) (*management.RegistrationResponse, error) {
	p.registrations.Add(1)
	return p.initializationBarrierPeer.RegisterHunter(ctx, r)
}
func (p *shutdownTransportPeer) StreamPackets(s grpc.BidiStreamingServer[data.PacketBatch, data.StreamControl]) error {
	first, err := s.Recv()
	if err != nil {
		return err
	}
	if len(first.Packets) != 0 {
		p.received.Add(int32(len(first.Packets)))
	}
	if err = s.Send(&data.StreamControl{FlowControl: data.FlowControl_FLOW_CONTINUE}); err != nil {
		return err
	}
	close(p.ready)
	<-p.release
	defer close(p.joined)
	for {
		b, err := s.Recv()
		if err != nil {
			return err
		}
		p.received.Add(int32(len(b.Packets)))
	}
}

func shutdownTransportPacket(t *testing.T) capture.PacketInfo {
	t.Helper()
	base := offlineRawPacket(t, 1)
	eth := base.Packet.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	ip := base.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	udp := base.Packet.Layer(layers.LayerTypeUDP).(*layers.UDP)
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, gopacket.Payload(make([]byte, 60000))))
	base.Packet = gopacket.NewPacket(b.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
	base.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(b.Bytes()), Length: len(b.Bytes())}
	return base
}

func TestHunterShutdownJoinsActualBackpressuredRawSend(t *testing.T) {
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	accepted := make(chan struct{})
	close(accepted)
	peer := &shutdownTransportPeer{initializationBarrierPeer: initializationBarrierPeer{registration: make(chan struct{}, 1), accept: accepted}, ready: make(chan struct{}), release: make(chan struct{}), joined: make(chan struct{})}
	release := sync.OnceFunc(func() { close(peer.release) })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.StaticStreamWindowSize(65535), grpc.StaticConnWindowSize(65535), grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
	management.RegisterManagementServiceServer(server, peer)
	data.RegisterDataServiceServer(server, peer)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { release(); server.Stop(); require.NoError(t, <-served) })
	h, err := New(Config{HunterID: "shutdown-transport", ProcessorAddr: listener.Addr().String(), CaptureInterfaces: emptyPathCaptureInterfaces(t), BufferSize: 128, BatchSize: 32, BatchTimeout: time.Hour, SendTimeout: time.Hour, NoFilterPolicy: "allow", TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key})
	require.NoError(t, err)
	clock := manualclock.New()
	h.shutdownClock = clock
	require.NoError(t, h.captureManager.PrepareBuffer())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- h.Start(ctx) }()
	var finished bool
	t.Cleanup(func() {
		cancel()
		release()
		if !finished {
			select {
			case <-result:
			case <-time.After(5 * time.Second):
				t.Error("hunter did not join")
			}
		}
		require.NoError(t, h.Close())
	})
	shutdownTestWait(t, peer.ready)
	readyCtx, readyCancel := context.WithTimeout(ctx, 5*time.Second)
	defer readyCancel()
	_, err = h.connectionManager.WaitAcceptedMode(readyCtx)
	require.NoError(t, err)
	packets := make([]capture.PacketInfo, 64)
	for i := range packets {
		packets[i] = shutdownTransportPacket(t)
	}
	for _, packet := range packets {
		require.True(t, h.captureManager.GetPacketBuffer().Send(packet))
	}
	require.Eventually(t, func() bool {
		buf := make([]byte, 2<<20)
		n := runtime.Stack(buf, true)
		for _, stack := range strings.Split(string(buf[:n]), "\n\n") {
			if strings.Contains(stack, "(*writeQuota).get") && strings.Contains(stack, "(*clientStream).SendMsg") && strings.Contains(stack, "forwarding.(*Manager).sendBatch") {
				return true
			}
		}
		return false
	}, 5*time.Second, time.Millisecond, "the real sender must be parked in gRPC write quota, not only waiting for a receipt")
	require.EqualValues(t, 64, h.statsCollector.GetMatched())
	require.EqualValues(t, 32, h.statsCollector.GetForwarded(), "one message was handed to gRPC; this does not claim receiver custody")
	require.Zero(t, peer.received.Load(), "receiver consumed readiness only")
	cancel()
	shutdownTestWait(t, h.shutdown.Load().coordinator.StopRequested())
	shutdownTestTimers(t, clock)
	clock.Advance(5*time.Second - time.Nanosecond)
	require.NoError(t, h.ctx.Err(), "accepted transport retains its lifetime before the exact drain boundary")
	select {
	case err := <-result:
		finished = true
		t.Fatalf("shutdown returned before the drain boundary: %v", err)
	default:
	}
	require.ErrorIs(t, h.Close(), ErrHunterRunning)
	require.EqualValues(t, 32, h.statsCollector.GetForwarded())
	require.Zero(t, h.statsCollector.GetDropped())
	require.Zero(t, h.statsCollector.GetSendErrorPacketProducts())
	h.requestShutdown() // Repeated stop preserves the original absolute deadline.
	clock.Advance(time.Nanosecond)
	var outcome *huntershutdown.Error
	select {
	case err := <-result:
		finished = true
		require.ErrorAs(t, err, &outcome)
		require.Equal(t, huntershutdown.IncompleteDelivery, outcome.Outcome)
		require.True(t, outcome.OwnerJoined)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("drain cancellation did not join the real Send")
	}
	shutdownTestWait(t, h.RunDone())
	require.EqualValues(t, 32, h.statsCollector.GetSendErrorPacketProducts())
	require.EqualValues(t, 32, h.statsCollector.GetDropped(), "failed handoff is counted once")
	require.Empty(t, h.batchQueue)
	require.Nil(t, h.packetSpool, "best-effort has no reliable custody store")
	before := h.statsCollector.ToProto(0)
	require.NoError(t, h.Close())
	release()
	shutdownTestWait(t, peer.joined)
	require.Equal(t, before, h.statsCollector.ToProto(0), "retired stream cannot mutate counters after actual join")
	require.EqualValues(t, 1, peer.registrations.Load(), "draining cannot reconnect")
}
