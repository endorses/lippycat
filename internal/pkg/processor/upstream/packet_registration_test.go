package upstream

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type packetRegistrationService struct {
	candidateService
	data.UnimplementedReliablePacketServiceServer
	expected                      []byte
	omitRelayHeader               bool
	omitReliableHeader            bool
	offer                         atomic.Uint32
	liveOffer                     atomic.Uint32
	bestEffortLiveOffer           atomic.Uint32
	bestEffortLiveTCPV2Offer      atomic.Bool
	bestEffortReplayOffer         atomic.Uint32
	offlineTCPReplayOffer         atomic.Uint32
	offlineTCPReplayV2Offer       atomic.Bool
	reliableOfflineTCPReplayOffer atomic.Uint32
	reliableOfflineTCPV2Offer     atomic.Bool
	reliableLiveTCPOffer          atomic.Uint32
	reliableLiveTCPV2Offer        atomic.Bool
	reliablePayloads              atomic.Int64
	relayHandler                  func(data.RelayDataService_StreamRelayPacketsServer) error
	reliableHandler               func(data.ReliablePacketService_StreamReliablePacketsServer, *data.ReliablePacketMessage) error
}

func (s *packetRegistrationService) RegisterProcessor(ctx context.Context, req *management.ProcessorRegistration) (*management.ProcessorRegistrationResponse, error) {
	s.offer.Store(req.PacketStreamRegistrationVersion)
	s.liveOffer.Store(req.LiveFragmentOriginalsVersion)
	s.bestEffortLiveOffer.Store(req.BestEffortLiveFragmentOriginalsVersion)
	s.bestEffortLiveTCPV2Offer.Store(req.GetBestEffortLiveTcpOriginalsV2())
	s.bestEffortReplayOffer.Store(req.BestEffortReplayRelayVersion)
	s.offlineTCPReplayOffer.Store(req.OfflineTcpOriginalsVersion)
	s.offlineTCPReplayV2Offer.Store(req.GetBestEffortOfflineTcpOriginalsV2())
	s.reliableOfflineTCPReplayOffer.Store(req.ReliableOfflineTcpOriginalsVersion)
	s.reliableOfflineTCPV2Offer.Store(req.GetReliableOfflineTcpOriginalsV2())
	s.reliableLiveTCPOffer.Store(req.ReliableLiveTcpOriginalsVersion)
	s.reliableLiveTCPV2Offer.Store(req.GetReliableLiveTcpOriginalsV2())
	return s.candidateService.RegisterProcessor(ctx, req)
}

func (s *packetRegistrationService) StreamReliablePackets(stream data.ReliablePacketService_StreamReliablePacketsServer) error {
	open, err := stream.Recv()
	if err != nil {
		return err
	}
	if open.Batch != nil || len(open.Losses) != 0 || open.RetireSession || open.LossGeneration != 0 {
		return status.Error(codes.InvalidArgument, "expected a payload-free open")
	}
	if err := streamregistration.Packet.ValidateOpen(stream.Context(), s.expected); err != nil {
		return err
	}
	if marker := metadata.ValueFromIncomingContext(stream.Context(), "test-route"); len(marker) != 1 || marker[0] != "central" {
		return status.Error(codes.InvalidArgument, "lost unrelated outgoing metadata")
	}
	if len(s.expected) > 0 && !s.omitReliableHeader {
		if err := stream.SendHeader(streamregistration.Packet.Confirmation(stream.Context())); err != nil {
			return err
		}
	}
	if s.reliableHandler != nil {
		return s.reliableHandler(stream, open)
	}
	if err := stream.Send(&data.ReliablePacketControl{ProtocolVersion: 1, Identity: open.Identity}); err != nil {
		return err
	}
	for {
		_, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		s.reliablePayloads.Add(1)
	}
}

func (s *packetRegistrationService) StreamRelayPackets(stream data.RelayDataService_StreamRelayPacketsServer) error {
	if err := streamregistration.Packet.ValidateOpen(stream.Context(), s.expected); err != nil {
		return err
	}
	if len(s.expected) > 0 && !s.omitRelayHeader {
		if err := stream.SendHeader(streamregistration.Packet.Confirmation(stream.Context())); err != nil {
			return err
		}
	}
	if s.relayHandler != nil {
		return s.relayHandler(stream)
	}
	return s.candidateService.StreamRelayPackets(stream)
}

func startPacketRegistrationService(t *testing.T, service *packetRegistrationService) *Manager {
	t.Helper()
	return startPacketRegistrationServiceWithConfig(t, service, Config{ProcessorID: "relay", ListenAddress: "localhost:55555", Failover: failover.Config{AttemptTimeout: 3 * time.Second}})
}

func startAuthenticatedPacketRegistrationService(t *testing.T, service *packetRegistrationService, timeout time.Duration) *Manager {
	t.Helper()
	security := eventDestinationConfig(t)
	config := Config{
		ProcessorID: "relay", ListenAddress: "localhost:55555", TLSEnabled: true,
		TLSCAFile: security.TLSCAFile, TLSCertFile: security.TLSCertFile, TLSKeyFile: security.TLSKeyFile,
		Failover: failover.Config{AttemptTimeout: timeout},
	}
	pair, err := tls.LoadX509KeyPair(config.TLSCertFile, config.TLSKeyFile)
	require.NoError(t, err)
	payload, err := os.ReadFile(config.TLSCAFile)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM(payload))
	return startPacketRegistrationServiceWithConfig(t, service, config, grpc.Creds(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
	})))
}

func startPacketRegistrationServiceWithConfig(t *testing.T, service *packetRegistrationService, config Config, opts ...grpc.ServerOption) *Manager {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(opts...)
	management.RegisterManagementServiceServer(server, service)
	data.RegisterDataServiceServer(server, service)
	data.RegisterRelayDataServiceServer(server, service)
	data.RegisterReliablePacketServiceServer(server, service)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		require.NoError(t, <-done)
	})
	config.Address = listener.Addr().String()
	m := NewManager(config, nil)
	t.Cleanup(m.Disconnect)
	return m
}

func TestPacketRegistrationRejectsIncompatibleRelaySelections(t *testing.T) {
	token := bytes.Repeat([]byte{1}, streamregistration.GenerationSize)
	for _, tc := range []struct {
		name              string
		version, rawRelay uint32
		token             []byte
		mode              management.ForwardingMode
	}{
		{"missing", 1, 1, nil, management.ForwardingMode_FORWARDING_MODE_PACKETS},
		{"short", 1, 1, token[:len(token)-1], management.ForwardingMode_FORWARDING_MODE_PACKETS},
		{"unknown", 2, 1, token, management.ForwardingMode_FORWARDING_MODE_PACKETS},
		{"legacy with token", 0, 1, token, management.ForwardingMode_FORWARDING_MODE_PACKETS},
		{"unspecified mode", 1, 1, token, management.ForwardingMode_FORWARDING_MODE_UNSPECIFIED},
		{"legacy raw relay", 1, 0, token, management.ForwardingMode_FORWARDING_MODE_PACKETS},
		{"event route", 1, 1, token, management.ForwardingMode_FORWARDING_MODE_EVENTS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &packetRegistrationService{candidateService: candidateService{registration: &management.ProcessorRegistrationResponse{Accepted: true, AcceptedForwardingMode: tc.mode, RawRelayVersion: tc.rawRelay, PacketStreamRegistrationVersion: tc.version, PacketStreamGeneration: tc.token}}}
			m := startPacketRegistrationService(t, s)
			if tc.mode == management.ForwardingMode_FORWARDING_MODE_EVENTS {
				m.config.ForwardMode = "events"
				s.registration.AcceptedEventApiMajor = 1
				s.registration.AcceptedSemanticProfileRevision = 1
				s.registration.AcceptedEventKinds = []int32{1, 2, 3, 4, 5, 6, 7}
			}
			require.Error(t, m.connectAndRegister())
			require.EqualValues(t, streamregistration.Version, s.offer.Load())
			require.False(t, m.IsConnected())
			require.Zero(t, s.batches.Load())
		})
	}
}

func TestPacketRegistrationBindsRelayAndReliableProxyToImmediateHop(t *testing.T) {
	token := bytes.Repeat([]byte{2}, streamregistration.GenerationSize)
	obsolete := bytes.Repeat([]byte{7}, streamregistration.GenerationSize)
	for _, tc := range []struct {
		name                    string
		selection, expected     []byte
		omitRelay, omitReliable bool
		connects                bool
	}{
		{"confirmed", token, token, false, false, true},
		{"legacy strips inherited token", nil, nil, false, false, true},
		{"missing relay header", token, token, true, false, false},
		{"stale registration", obsolete, token, false, false, false},
		{"missing reliable header", token, token, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selectedVersion := uint32(0)
			if len(tc.selection) > 0 {
				selectedVersion = streamregistration.Version
			}
			s := &packetRegistrationService{
				candidateService: candidateService{relayBatches: make(chan *data.PacketBatch, 1), registration: &management.ProcessorRegistrationResponse{Accepted: true, RawRelayVersion: 1, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS, PacketStreamRegistrationVersion: selectedVersion, PacketStreamGeneration: tc.selection}},
				expected:         tc.expected, omitRelayHeader: tc.omitRelay, omitReliableHeader: tc.omitReliable,
			}
			m := startPacketRegistrationService(t, s)
			err := m.connectAndRegister()
			require.EqualValues(t, streamregistration.Version, s.offer.Load())
			if !tc.connects {
				require.Error(t, err)
				require.False(t, m.IsConnected())
				require.Empty(t, s.relayBatches)
				require.Zero(t, s.batches.Load())
				return
			}
			require.NoError(t, err)
			m.Forward(&data.PacketBatch{Sequence: 1, Packets: []*data.CapturedPacket{{}}})
			select {
			case got := <-s.relayBatches:
				require.EqualValues(t, 1, got.Sequence)
			case <-time.After(3 * time.Second):
				t.Fatal("no batch on confirmed relay stream")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			ctx = metadata.AppendToOutgoingContext(ctx, "test-route", "central")
			ctx = streamregistration.Packet.WithGeneration(ctx, obsolete)
			stream, err := m.OpenReliablePacketStream(ctx)
			require.NoError(t, err)
			defer func() { require.NoError(t, stream.CloseSend()) }()
			payload := &data.ReliablePacketMessage{ProtocolVersion: 1, Batch: &data.PacketBatch{Sequence: 2}}
			if selectedVersion != 0 {
				require.Error(t, stream.Send(payload))
				require.Error(t, stream.Send(&data.ReliablePacketMessage{RetireSession: true}))
			}
			require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: &data.RawPacketIdentity{SourceId: "hunter"}, RelayId: "relay"}))
			if selectedVersion != 0 {
				require.Error(t, stream.Send(payload))
			}
			_, err = stream.Recv()
			if tc.omitReliable {
				require.Error(t, err)
				require.Error(t, stream.Send(payload))
				require.Zero(t, s.reliablePayloads.Load())
				return
			}
			require.NoError(t, err)
			require.NoError(t, stream.Send(payload))
			require.Eventually(t, func() bool { return s.reliablePayloads.Load() == 1 }, time.Second, time.Millisecond)
		})
	}
}

func TestPacketRegistrationPacketFallbackAndUnregisteredLegacy(t *testing.T) {
	token := bytes.Repeat([]byte{9}, streamregistration.GenerationSize)
	versioned := &packetRegistrationService{expected: token, candidateService: candidateService{
		registration: &management.ProcessorRegistrationResponse{
			Accepted: true, AcceptedForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS, RawRelayVersion: 1,
			PacketStreamRegistrationVersion: streamregistration.Version, PacketStreamGeneration: token,
		},
	}}
	m := startPacketRegistrationService(t, versioned)
	m.config.ForwardMode, m.config.EventFallbackToPackets = "events", true
	require.NoError(t, m.connectAndRegister())
	require.False(t, m.ForwardingEvents())
	require.Equal(t, token, m.generation.packetStreamGeneration)
	m.cleanup()

	legacy := &packetRegistrationService{candidateService: candidateService{relayBatches: make(chan *data.PacketBatch, 1), registration: &management.ProcessorRegistrationResponse{Accepted: true, RawRelayVersion: 1}}}
	endpoint := startPacketRegistrationService(t, legacy).config.Endpoints[0]
	require.NoError(t, m.connectEndpoint(endpoint))
	require.Empty(t, m.generation.packetStreamGeneration)
	m.Forward(&data.PacketBatch{Sequence: 3, Packets: []*data.CapturedPacket{{}}})
	select {
	case got := <-legacy.relayBatches:
		require.EqualValues(t, 3, got.Sequence)
	case <-time.After(3 * time.Second):
		t.Fatal("no batch after legacy reconnect")
	}
	unregistered := NewManager(Config{Address: endpoint.Address}, nil)
	t.Cleanup(unregistered.Disconnect)
	require.NoError(t, unregistered.connectAndRegister())
	require.Empty(t, unregistered.generation.packetStreamGeneration)
	unregistered.Forward(&data.PacketBatch{Sequence: 4, Packets: []*data.CapturedPacket{{}}})
	require.Eventually(t, func() bool { return legacy.batches.Load() == 1 }, time.Second, time.Millisecond)
	require.EqualValues(t, 1, legacy.registrations.Load(), "unregistered legacy forwarding skips registration")
}

type packetReadinessHeaders struct {
	grpc.ClientStream
	headers metadata.MD
	reads   int
}

func (s *packetReadinessHeaders) Header() (metadata.MD, error) {
	s.reads++
	return s.headers, nil
}

func TestPacketRegistrationReadinessHeaders(t *testing.T) {
	legacy := &packetReadinessHeaders{}
	require.NoError(t, streamregistration.Packet.VerifyStream(t.Context(), legacy))
	require.Zero(t, legacy.reads)

	ctx := streamregistration.Packet.WithGeneration(t.Context(), bytes.Repeat([]byte{1}, streamregistration.GenerationSize))
	md, _ := metadata.FromOutgoingContext(ctx)
	confirmed := streamregistration.Packet.Confirmation(metadata.NewIncomingContext(t.Context(), md))
	duplicate := &packetReadinessHeaders{headers: metadata.Join(confirmed, confirmed)}
	require.Error(t, streamregistration.Packet.VerifyStream(ctx, duplicate))
	require.Equal(t, 1, duplicate.reads)
}
