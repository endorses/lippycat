//go:build all

package hunter

import (
	"context"
	"crypto/tls"
	"errors"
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
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

type pausedFilePolicyPeer struct {
	initializationBarrierPeer
	initial      *management.Filter
	updates      chan *management.FilterUpdate
	streamJoined chan struct{}
	join         sync.Once
	products     atomic.Uint64
}

func (p *pausedFilePolicyPeer) RegisterHunter(_ context.Context, registration *management.HunterRegistration) (*management.RegistrationResponse, error) {
	return &management.RegistrationResponse{
		Accepted: true, AssignedId: registration.GetHunterId(), Filters: []*management.Filter{p.initial},
		AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS,
		RawLinkTypeBits:        packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile,
		OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
	}, nil
}

func (p *pausedFilePolicyPeer) SubscribeFilters(_ *management.FilterRequest, stream grpc.ServerStreamingServer[management.FilterUpdate]) error {
	for {
		select {
		case update := <-p.updates:
			if err := stream.Send(update); err != nil {
				return err
			}
		case <-stream.Context().Done():
			return stream.Context().Err()
		}
	}
}

func (p *pausedFilePolicyPeer) StreamPackets(stream grpc.BidiStreamingServer[data.PacketBatch, data.StreamControl]) error {
	defer p.join.Do(func() { close(p.streamJoined) })
	if _, err := openFiniteDNSFileStream(stream, data.FlowControl_FLOW_PAUSE); err != nil {
		return err
	}
	for {
		batch, err := stream.Recv()
		if err != nil {
			return err
		}
		p.products.Add(uint64(len(batch.GetPackets())))
	}
}

func openFiniteDNSFileStream(stream data.DataService_StreamPacketsServer, flow data.FlowControl) (packetwire.BestEffortReplayIdentity, error) {
	open, err := stream.Recv()
	if err != nil {
		return packetwire.BestEffortReplayIdentity{}, err
	}
	identity, replay, err := packetwire.ParseBestEffortReplayOpen(open)
	if err != nil || !replay {
		return packetwire.BestEffortReplayIdentity{}, errors.Join(errors.New("expected historical file replay opening"), err)
	}
	return identity, stream.Send(&data.StreamControl{
		FlowControl: flow, RawLinkTypeBits: packetwire.FullLinkTypeBits,
		PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
	})
}

type finiteDNSFilePeer interface {
	data.DataServiceServer
	management.ManagementServiceServer
}

func newFiniteDNSFileHunter(t *testing.T, peer finiteDNSFilePeer, originals []capture.PacketInfo, passes uint32, filterID string) (*Hunter, <-chan *dnscapture.PacketProcessor) {
	t.Helper()
	input := filepath.Join(t.TempDir(), "active-dns.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for _, original := range originals {
		require.NoError(t, writer.WritePacket(original.Packet.Metadata().CaptureInfo, original.Packet.Data()))
	}
	require.NoError(t, file.Close())
	pair, certificate, key, roots := rawIntegrationCertificate(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
	})))
	management.RegisterManagementServiceServer(server, peer)
	data.RegisterDataServiceServer(server, peer)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })

	h, err := New(Config{
		HunterID: "edge", ProcessorAddr: listener.Addr().String(), OfflineFiles: []string{input}, OfflinePasses: &passes,
		TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key,
		NoFilterPolicy: "deny", SupportedFilterTypes: protocolcatalog.MustLookup("dns").SupportedFilterTypes,
		BatchSize: 10, BatchTimeout: time.Hour, BatchQueueSize: 1, BufferSize: 2, ForwardingPayloadBytes: 640 + finiteMessageProofBytes(filterID),
		Failover: failover.Config{AttemptTimeout: time.Second, ReconnectAttempts: 1},
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	owners := make(chan *dnscapture.PacketProcessor, passes)
	require.NoError(t, h.ConfigureCaptureProtocolPass(t.Context(), func(ctx context.Context, h *Hunter) (CaptureProtocolPass, error) {
		owner, err := dnscapture.NewPacketProcessor(ctx, h, dnscapture.PacketProcessorConfig{
			Ports: []uint16{53}, MaxBytes: 1 << 20, MaxSessions: 4, MaxAge: 30 * time.Second, ObservationClock: observationclock.NewReplay(),
		})
		if err != nil {
			return CaptureProtocolPass{}, err
		}
		owners <- owner
		return CaptureProtocolPass{Processor: owner, Close: func() error { owner.Close(); return nil }}, nil
	}))
	return h, owners
}

func TestFinitePolicyReplacementRefusesWhileNativeOutputIsPaused(t *testing.T) {
	const domain = "retained.example.test"
	frame := nativeDNSFrame(t, domain)
	originals := nativeDNSOriginals(t, frame, frame, frame, frame, frame, frame, frame)
	peer := &pausedFilePolicyPeer{
		initial: dnsNativeRule("original-rule", domain), updates: make(chan *management.FilterUpdate, 1), streamJoined: make(chan struct{}),
	}
	h, owners := newFiniteDNSFileHunter(t, peer, originals, 1, peer.initial.Id)
	dns := <-owners
	ctx, _, done := runFiniteHunter(t, h)
	require.Eventually(t, func() bool { return len(h.batchQueue) == 1 && dns.Stats().RetainedPackets > 0 }, time.Second, time.Millisecond)
	producer := h.packetProducerForCallback()
	require.NotNil(t, producer)
	completion := h.captureManager.Completion()
	require.NotNil(t, completion)
	epoch := h.captureManager.ActiveCaptureEpoch()
	require.NotEmpty(t, epoch)
	require.Zero(t, peer.products.Load())
	require.False(t, h.bestEffortReplay.queue.Incomplete())
	select {
	case <-producer.ProductionDone():
		t.Fatal("producer must be waiting for output capacity when management publishes the replacement")
	default:
	}
	peer.updates <- &management.FilterUpdate{
		Snapshot: true, Filters: []*management.Filter{dnsNativeRule("replacement-rule", "replacement.example.test")},
	}

	const refusal = "finite capture cannot replace active policy or rewind its input"
	require.ErrorContains(t, finiteHunterResult(t, done), refusal)
	require.ErrorContains(t, h.terminalError(), refusal)
	require.NoError(t, ctx.Err(), "the update must terminate the run while the receiver remains paused")
	installed := h.filterManager.GetFilters()
	require.Len(t, installed, 1)
	require.True(t, proto.Equal(peer.initial, installed[0]), "the original policy must remain installed")
	retired := h.captureManager.Completion()
	require.NotNil(t, retired)
	require.Equal(t, completion.Done(), retired.Done(), "policy refusal must preserve the source generation")
	require.Equal(t, epoch, h.captureManager.ActiveCaptureEpoch())
	select {
	case <-completion.Done():
	default:
		t.Fatal("source did not retire")
	}
	select {
	case <-producer.ProductionDone():
	default:
		t.Fatal("native producer did not retire")
	}
	select {
	case <-peer.streamJoined:
	case <-time.After(time.Second):
		t.Fatal("paused stream did not retire")
	}
	require.Zero(t, peer.products.Load())
	require.Empty(t, h.batchQueue)
	require.Zero(t, h.ForwardingPayloadSnapshot().Bytes)
	require.Zero(t, dns.Stats().RetainedPackets)
	require.Zero(t, dns.Stats().RetainedBytes)
}
