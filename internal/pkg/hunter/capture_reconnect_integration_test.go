//go:build all

package hunter

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/endorses/lippycat/internal/pkg/testutil/radiusfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type captureReconnectPeer struct {
	initializationBarrierPeer
	rules         []*management.Filter
	registrations atomic.Int32
	streams       atomic.Int32
	ready         chan int32
	batches       chan *data.PacketBatch
	disconnect    chan struct{}
}

func (p *captureReconnectPeer) RegisterHunter(_ context.Context, r *management.HunterRegistration) (*management.RegistrationResponse, error) {
	p.registrations.Add(1)
	return &management.RegistrationResponse{Accepted: true, AssignedId: r.HunterId, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS, Filters: p.rules}, nil
}
func (p *captureReconnectPeer) StreamPackets(s grpc.BidiStreamingServer[data.PacketBatch, data.StreamControl]) error {
	generation := p.streams.Add(1)
	first, err := s.Recv()
	if err != nil {
		return err
	}
	if len(first.Packets) != 0 {
		return status.Error(codes.InvalidArgument, "expected readiness probe")
	}
	if err = s.Send(&data.StreamControl{FlowControl: data.FlowControl_FLOW_CONTINUE}); err != nil {
		return err
	}
	p.ready <- generation
	for {
		batch, err := s.Recv()
		if err != nil {
			return err
		}
		if len(batch.Packets) == 0 {
			continue
		}
		select {
		case p.batches <- proto.Clone(batch).(*data.PacketBatch):
		case <-s.Context().Done():
			return s.Context().Err()
		}
		if generation == 1 {
			select {
			case <-p.disconnect:
				return status.Error(codes.Unavailable, "retire first transport after captured request")
			case <-s.Context().Done():
				return s.Context().Err()
			}
		}
	}
}
func captureReconnectReceive(t *testing.T, p *captureReconnectPeer) *data.CapturedPacket {
	t.Helper()
	select {
	case b := <-p.batches:
		require.Len(t, b.Packets, 1)
		return b.Packets[0]
	case <-time.After(5 * time.Second):
		t.Fatal("actual current transport did not receive selected RADIUS original")
		return nil
	}
}

func TestConfiguredRADIUSCorrelationSurvivesActualReconnectAndRejectsOldEpoch(t *testing.T) {
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	p := &captureReconnectPeer{rules: []*management.Filter{{Id: "radius-user", Enabled: true, Revision: 1, Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice@example.test"}}, ready: make(chan int32, 4), batches: make(chan *data.PacketBatch, 8), disconnect: make(chan struct{})}
	disconnect := sync.OnceFunc(func() { close(p.disconnect) })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})))
	management.RegisterManagementServiceServer(server, p)
	data.RegisterDataServiceServer(server, p)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { disconnect(); server.Stop(); require.NoError(t, <-served) })
	file, err := os.Open(filepath.Join(radiusfixture.Write(t), "acceptance.pcap"))
	require.NoError(t, err)
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	packets := make([]capture.PacketInfo, 2)
	for i := range packets {
		raw, ci, err := reader.ReadPacketData()
		require.NoError(t, err)
		packet := gopacket.NewPacket(raw, reader.LinkType(), gopacket.Default)
		packet.Metadata().CaptureInfo = ci
		packets[i] = capture.PacketInfo{Packet: packet, LinkType: reader.LinkType(), Interface: "eth0"}
	}
	require.NoError(t, file.Close())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	prepared := make(chan *Hunter, 1)
	result := make(chan error, 1)
	config := Config{HunterID: "radius-reconnect", ProcessorAddr: listener.Addr().String(), CaptureInterfaces: emptyPathCaptureInterfaces(t), BufferSize: 16, BatchSize: 1, BatchTimeout: time.Hour, TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, Failover: failover.Config{AttemptTimeout: 5 * time.Second, ReconnectAttempts: 0, RetryInitial: time.Millisecond, RetryMax: time.Millisecond}}
	go func() {
		result <- RunConfigured(ctx, config, Preparation{Setup: func(_ context.Context, _ context.Context, h *Hunter) (func() error, error) {
			if err := h.captureManager.PrepareBuffer(); err != nil {
				return nil, err
			}
			prepared <- h
			return nil, nil
		}})
	}()
	var h *Hunter
	select {
	case h = <-prepared:
	case <-time.After(5 * time.Second):
		t.Fatal("configured setup did not finish")
	}
	finished := false
	t.Cleanup(func() {
		cancel()
		disconnect()
		if !finished {
			select {
			case <-result:
			case <-time.After(15 * time.Second):
				t.Error("configured hunter did not join")
			}
		}
		require.NoError(t, h.Close())
	})
	ready := func(want int32) {
		t.Helper()
		select {
		case got := <-p.ready:
			require.Equal(t, want, got)
		case <-time.After(5 * time.Second):
			t.Fatal("real data readiness not reached")
		}
		readyCtx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		_, err := h.connectionManager.WaitAcceptedMode(readyCtx)
		require.NoError(t, err)
	}
	ready(1)
	first := h.connectionManager.GetForwardingManager()
	owner := h.radiusProcessor
	epoch := h.captureManager.ActiveCaptureEpoch()
	require.NotEmpty(t, epoch)
	counters := h.statsCollector.ToProto(0).CounterEpoch
	require.NotEmpty(t, counters)
	send := func(template capture.PacketInfo, at time.Time, change func([]byte)) {
		t.Helper()
		require.True(t, h.captureManager.GetPacketBuffer().SendBlocking(radiusLifetimePacket(t, template, at, change)))
	}
	send(packets[0], time.Now(), nil)
	request := captureReconnectReceive(t, p)
	require.Equal(t, string(radius.AssociationRequest), request.GetRadius().AssociationStatus)
	require.Len(t, request.GetRadius().Direct, 1)
	disconnect()
	ready(2)
	require.Eventually(t, func() bool { next := h.connectionManager.GetForwardingManager(); return next != nil && next != first }, 5*time.Second, time.Millisecond, "second real forwarding owner must publish before response input")
	require.Same(t, owner, h.radiusProcessor)
	require.Equal(t, epoch, h.captureManager.ActiveCaptureEpoch())
	require.Equal(t, counters, h.statsCollector.ToProto(0).CounterEpoch)
	send(packets[1], time.Now(), nil)
	response := captureReconnectReceive(t, p)
	require.Equal(t, string(radius.AssociationUnique), response.GetRadius().AssociationStatus)
	require.True(t, proto.Equal(request.GetRadius().RequestInstanceId, response.GetRadius().RequestInstanceId))
	require.True(t, proto.Equal(request.GetRadius().Direct[0], response.GetRadius().Inherited[0]))
	validation, correlation := owner.Stats()
	require.EqualValues(t, 2, validation.Valid)
	require.EqualValues(t, 1, correlation.Requests)
	require.EqualValues(t, 1, correlation.Unique)
	require.NoError(t, h.captureManager.Restart(h.filterManager.GetFilters()))
	nextEpoch := h.captureManager.ActiveCaptureEpoch()
	require.NotEmpty(t, nextEpoch)
	require.NotEqual(t, epoch, nextEpoch)
	boundary := h.captureManager.CaptureBoundary()
	require.False(t, boundary.IsZero())
	send(packets[1], boundary.Add(time.Millisecond), nil)
	send(packets[0], boundary.Add(2*time.Millisecond), func(raw []byte) { raw[14+20+8+1] = 99 })
	barrier := captureReconnectReceive(t, p)
	require.Equal(t, byte(99), barrier.GetRadius().Message[1], "old-epoch response cannot escape ahead of the selected ingress barrier")
	_, correlation = owner.Stats()
	require.EqualValues(t, 1, correlation.Missing)
	send(packets[0], boundary.Add(3*time.Millisecond), nil)
	fresh := captureReconnectReceive(t, p)
	send(packets[1], boundary.Add(4*time.Millisecond), nil)
	freshResponse := captureReconnectReceive(t, p)
	require.Equal(t, string(radius.AssociationUnique), freshResponse.GetRadius().AssociationStatus)
	require.True(t, proto.Equal(fresh.GetRadius().RequestInstanceId, freshResponse.GetRadius().RequestInstanceId))
	require.False(t, proto.Equal(request.GetRadius().RequestInstanceId, fresh.GetRadius().RequestInstanceId))
	require.Equal(t, counters, h.statsCollector.ToProto(0).CounterEpoch)
	require.Same(t, owner, h.radiusProcessor)
	cancel()
	select {
	case err := <-result:
		finished = true
		require.NoError(t, err)
	case <-time.After(15 * time.Second):
		t.Fatal("actual reconnect run did not settle")
	}
	shutdownTestWait(t, h.RunDone())
	require.EqualValues(t, 2, p.registrations.Load())
	require.EqualValues(t, 2, p.streams.Load())
}
