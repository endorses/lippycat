//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type replayRelayBarrier struct {
	grpc.ServerStream
	entered, release chan struct{}
	barrierPass      bool
}

func (s *replayRelayBarrier) RecvMsg(output any) error {
	err := s.ServerStream.RecvMsg(output)
	if err == nil {
		if message, ok := output.(*data.RelayPacketMessage); ok && message.GetBestEffortReplayOpen().GetCaptureEpoch() == "finish" {
			s.barrierPass = true
		}
	}
	if s.barrierPass && errors.Is(err, io.EOF) {
		close(s.entered)
		select {
		case <-s.release:
		case <-s.Context().Done():
			return s.Context().Err()
		}
	}
	return err
}

func (s *replayRelayBarrier) SendMsg(input any) error {
	control, ok := input.(*data.StreamControl)
	if !s.barrierPass || !ok || control.OfflineProvenanceVersion == 0 {
		return s.ServerStream.SendMsg(input)
	}
	paused := proto.CloneOf(control)
	paused.FlowControl = data.FlowControl_FLOW_PAUSE
	if err := s.ServerStream.SendMsg(paused); err != nil {
		return err
	}
	// An idle hunter cannot send while paused. The relay has to carry this
	// control before it asks the peer for the first data batch.
	return s.ServerStream.SendMsg(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
}

func TestBestEffortReplayRelayFlowHalfCloseAndRegistrationPin(t *testing.T) {
	const origin, relay, receiver = "edge", "relay", "central"
	pki := newRelayTestPKI(t)
	centralPair, centralCert, centralKey := pki.identity(t, receiver)
	central, err := newTestProcessor(t, Config{
		ProcessorID: receiver, ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: centralCert, TLSKeyFile: centralKey,
		RelayOrigins: map[string][]string{relay: {origin}},
	})
	require.NoError(t, err)
	entered, release := make(chan struct{}), make(chan struct{})
	centralAddr := serveRelayTestProcessor(t, central, centralPair, pki.pool, grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if info.FullMethod == data.RelayDataService_StreamRelayPackets_FullMethodName {
			stream = &replayRelayBarrier{ServerStream: stream, entered: entered, release: release}
		}
		return handler(srv, stream)
	}))
	relayPair, relayCert, relayKey := pki.identity(t, relay)
	middle, err := newTestProcessor(t, Config{
		ProcessorID: relay, ListenAddr: "127.0.0.1:0", UpstreamAddr: centralAddr, TLSEnabled: true, TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: relayCert, TLSKeyFile: relayKey,
	})
	require.NoError(t, err)
	middleAddr := serveRelayTestProcessor(t, middle, relayPair, pki.pool)
	require.NoError(t, middle.upstreamManager.Start())
	require.Eventually(t, middle.upstreamManager.IsConnected, 5*time.Second, time.Millisecond)
	connect := func(addr string, pair tls.Certificate) *grpc.ClientConn {
		t.Helper()
		conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool})))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close()) })
		return conn
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	edgePair, _, _ := pki.identity(t, origin)
	edge := connect(middleAddr, edgePair)
	registration, err := management.NewManagementServiceClient(edge).RegisterHunter(ctx, &management.HunterRegistration{
		HunterId: origin, PacketStreamRegistrationVersion: 1, RawLinkTypeBits: 32, PacketViewProfile: 1, OfflineProvenanceVersion: 1,
		FragmentOriginalsVersion: 1, FragmentViewRecipeVersion: 1,
	})
	require.NoError(t, err)
	require.True(t, registration.Accepted)
	rpc := streamregistration.Packet.WithGeneration(ctx, registration.PacketStreamGeneration)
	open := func(epoch string) (data.DataService_StreamPacketsClient, *data.StreamControl, error) {
		t.Helper()
		stream, err := data.NewDataServiceClient(edge).StreamPackets(rpc)
		require.NoError(t, err)
		probe, err := (packetwire.BestEffortReplayIdentity{ProducerSessionID: "sender", CaptureEpoch: epoch}).OpenBatch(origin)
		require.NoError(t, err)
		require.NoError(t, stream.Send(probe))
		ready, err := stream.Recv()
		return stream, ready, err
	}
	batch := func(epoch string, stream data.DataService_StreamPacketsClient) {
		t.Helper()
		wire, _ := fragmentReplayExample(t, &data.PacketBatch{HunterId: origin, ProducerSessionId: "sender", CaptureEpoch: epoch}, 1)
		require.NoError(t, stream.Send(wire))
		ack, err := stream.Recv()
		require.NoError(t, err)
		require.Equal(t, wire.Sequence, ack.AckSequence)
	}
	stream, ready, err := open("finish")
	require.NoError(t, err)
	require.EqualValues(t, 1, ready.FragmentViewRecipeVersion)
	require.Equal(t, data.FlowControl_FLOW_PAUSE, ready.FlowControl)
	resumed, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, data.FlowControl_FLOW_RESUME, resumed.FlowControl)
	require.Zero(t, resumed.AckSequence)
	batch("finish", stream)
	require.NoError(t, stream.CloseSend())
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("terminal did not receive the deliberate half-close")
	}
	finished := make(chan error, 1)
	go func() { _, err := stream.Recv(); finished <- err }()
	select {
	case err := <-finished:
		t.Fatalf("relay reported completion before the terminal finished: %v", err)
	default:
	}
	close(release)
	require.ErrorIs(t, <-finished, io.EOF)

	broken, _, err := open("replaced-route")
	require.NoError(t, err)
	batch("replaced-route", broken)
	old := central.downstreamManager.Get(relay).GetForwardingContract().PacketGeneration
	_, err = management.NewManagementServiceClient(connect(centralAddr, relayPair)).RegisterProcessor(ctx, &management.ProcessorRegistration{
		ProcessorId: relay, ListenAddress: "127.0.0.1:0", PacketStreamRegistrationVersion: 1, RawLinkTypeBits: 32, PacketViewProfile: 1, OfflineProvenanceVersion: 1,
		BestEffortReplayRelayVersion: packetwire.BestEffortReplayRelayVersion,
	})
	require.NoError(t, err)
	_, err = broken.Recv()
	require.Error(t, err)
	require.Eventually(t, func() bool {
		generation := central.downstreamManager.Get(relay).GetForwardingContract().PacketGeneration
		return generation > old+1 && middle.upstreamManager.IsConnected()
	}, 5*time.Second, time.Millisecond)
	_, _, err = open("replaced-route")
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "%v", err)
	require.EqualValues(t, 2, central.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	require.Zero(t, middle.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	require.NoError(t, middle.Shutdown())
}

func TestBestEffortReplayRelayRegistryFencesReopens(t *testing.T) {
	p := &Processor{config: Config{MaxHunters: 1}}
	registration, nextRegistration := make(chan struct{}), make(chan struct{})
	open := &data.BestEffortReplayRelayOpen{Origin: "edge", ProducerSessionId: "sender", CaptureEpoch: "first", OfflineProvenanceVersion: 1, FragmentOriginalsVersion: 1}
	attach := func(open *data.BestEffortReplayRelayOpen, registration <-chan struct{}) (*bestEffortReplayRelayPass, func(), error) {
		t.Helper()
		id, err := packetwire.ValidateBestEffortReplayRelayOpen(open)
		require.NoError(t, err)
		return p.attachBestEffortReplayRoute(t.Context(), open, id, registration)
	}
	first, detach, err := attach(open, registration)
	require.NoError(t, err)
	_, _, err = attach(open, registration)
	require.Equal(t, codes.Aborted, status.Code(err))
	detach()
	second, detach, err := attach(open, registration)
	require.NoError(t, err)
	require.Same(t, first, second)
	detach()
	changed := proto.CloneOf(open)
	changed.FragmentViewRecipeVersion = 1
	_, _, err = attach(changed, registration)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	changed.FragmentOriginalsVersion, changed.FragmentViewRecipeVersion = 0, 0
	changed.OfflineTcpOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
	_, _, err = attach(changed, registration)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	_, _, err = attach(open, nextRegistration)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	other := proto.CloneOf(open)
	other.Origin = "other"
	_, _, err = attach(other, nextRegistration)
	require.Equal(t, codes.ResourceExhausted, status.Code(err))
	close(registration)
	_, detach, err = attach(other, nextRegistration)
	require.NoError(t, err)
	detach()
	require.Len(t, p.bestEffortReplayRoutes.passes, 1)
}

func TestOfflineTCPReplayRelayRejectsInvalidGroupBeforeRecording(t *testing.T) {
	p := &Processor{}
	id := packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "pass"}
	open := &data.BestEffortReplayRelayOpen{
		Origin: "edge", ProducerSessionId: id.ProducerSessionID, CaptureEpoch: id.CaptureEpoch,
		OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion, OfflineTcpOriginalsVersion: packetwire.OfflineTCPOriginalsVersion,
	}
	packet := preparedCallPacket(t, "physical", 0, 0, 0)
	packet.OfflineTcpOriginals = &data.OfflineTCPOriginals{}
	wire := &data.PacketBatch{
		HunterId: open.Origin, ProducerSessionId: id.ProducerSessionID, CaptureEpoch: id.CaptureEpoch,
		Sequence: 1, Packets: []*data.CapturedPacket{packet},
	}
	err := p.forwardBestEffortReplayBatch(t.Context(), nil, open, id, packetwire.FullLinkTypeBits, 0, wire, func(*data.PacketBatch, time.Time) error {
		t.Fatal("relay recorded an invalid TCP group")
		return nil
	})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}
