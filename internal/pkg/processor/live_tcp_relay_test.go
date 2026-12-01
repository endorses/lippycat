//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"io"
	"sync/atomic"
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

type liveTCPRelayWitness struct {
	grpc.ServerStream
	lastOpen  *atomic.Pointer[data.RelayPacketMessage]
	lastBatch *atomic.Pointer[data.RelayPacketMessage]
}

func (s liveTCPRelayWitness) RecvMsg(output any) error {
	if err := s.ServerStream.RecvMsg(output); err != nil {
		return err
	}
	message := output.(*data.RelayPacketMessage)
	if message.Batch != nil {
		s.lastBatch.Store(proto.CloneOf(message))
	} else if message.LiveTcpOriginalsVersion != 0 || message.LiveTcpOrigin != "" ||
		message.LiveFragmentOriginalsVersion != 0 || message.LiveFragmentOrigin != "" {
		// The upstream manager also opens its ordinary packet stream.
		s.lastOpen.Store(proto.CloneOf(message))
	}
	return nil
}

func TestBestEffortLiveTCPRelayPinsOriginAndValidatesBeforeAccounting(t *testing.T) {
	const childID, relayID, terminalID = "downstream", "relay", "terminal"
	const origin, onlyNear = "edge", "delegated-only-at-relay"
	const version = packetwire.LiveTCPOriginalsVersion
	badBatches := []struct {
		origin string
		mutate func(*data.RelayPacketMessage)
	}{
		{"origin-swap", func(m *data.RelayPacketMessage) { m.Batch.HunterId = origin }},
		{"late-origin", func(m *data.RelayPacketMessage) { m.LiveTcpOrigin = "late-origin" }},
		{"late-version", func(m *data.RelayPacketMessage) { m.LiveTcpOriginalsVersion = version }},
		{"changed-contributor", func(m *data.RelayPacketMessage) {
			frame := m.Batch.Packets[0].LiveTcpOriginals.Records[0].Data
			frame[len(frame)-1] ^= 0xff
		}},
	}
	delegated := []string{origin}
	for _, refused := range badBatches {
		delegated = append(delegated, refused.origin)
	}
	pki := newRelayTestPKI(t)
	terminalPair, terminalCert, terminalKey := pki.identity(t, terminalID)
	terminal, err := newTestProcessor(t, Config{
		ProcessorID: terminalID, ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: terminalCert, TLSKeyFile: terminalKey, TLSCAFile: pki.caFile,
		RelayOrigins: map[string][]string{relayID: delegated},
	})
	require.NoError(t, err)
	var terminalOpen, terminalBatch atomic.Pointer[data.RelayPacketMessage]
	terminalAddress := serveRelayTestProcessor(t, terminal, terminalPair, pki.pool,
		grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			if info.FullMethod == data.RelayDataService_StreamRelayPackets_FullMethodName {
				stream = liveTCPRelayWitness{ServerStream: stream, lastOpen: &terminalOpen, lastBatch: &terminalBatch}
			}
			return handler(srv, stream)
		}),
	)
	nearDelegation := append(append([]string(nil), delegated...), onlyNear)
	relayPair, relayCert, relayKey := pki.identity(t, relayID)
	relay, err := newTestProcessor(t, Config{
		ProcessorID: relayID, ListenAddr: "127.0.0.1:0", UpstreamAddr: terminalAddress, TLSEnabled: true, TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: relayCert, TLSKeyFile: relayKey,
		RelayOrigins: map[string][]string{childID: nearDelegation},
	})
	require.NoError(t, err)
	relayAddress := serveRelayTestProcessor(t, relay, relayPair, pki.pool)
	require.NoError(t, relay.upstreamManager.Start())
	require.Eventually(t, relay.upstreamManager.SupportsBestEffortLiveTCPOriginals, 5*time.Second, time.Millisecond)

	childPair, _, _ := pki.identity(t, childID)
	conn, err := grpc.NewClient(relayAddress, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{childPair}, RootCAs: pki.pool,
	})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	mgr, client := management.NewManagementServiceClient(conn), data.NewRelayDataServiceClient(conn)
	register := func(offer uint32) (*management.ProcessorRegistrationResponse, error) {
		return mgr.RegisterProcessor(ctx, &management.ProcessorRegistration{
			ProcessorId: childID, ListenAddress: "127.0.0.1:0", RawLinkTypeBits: 32, PacketViewProfile: packetwire.OriginalPacketViewProfile,
			PacketStreamRegistrationVersion: streamregistration.Version, BestEffortLiveTcpOriginalsVersion: offer,
		})
	}
	open := func(t *testing.T, rpc context.Context, captureOrigin string, offer uint32, alter func(*data.RelayPacketMessage)) (data.RelayDataService_StreamRelayPacketsClient, *data.StreamControl, error) {
		t.Helper()
		stream, err := client.StreamRelayPackets(rpc)
		require.NoError(t, err)
		probe := &data.RelayPacketMessage{
			RelayId: childID, ProtocolVersion: 1, RawLinkTypeBits: 32, PacketViewProfile: packetwire.OriginalPacketViewProfile,
			LiveTcpOriginalsVersion: offer, LiveTcpOrigin: captureOrigin,
		}
		if alter != nil {
			alter(probe)
		}
		require.NoError(t, stream.Send(probe))
		ready, err := stream.Recv()
		return stream, ready, err
	}
	contact := func(t *testing.T) time.Time {
		t.Helper()
		proc := relay.downstreamManager.Get(childID)
		require.NotNil(t, proc)
		contract, ok := relay.downstreamManager.AdmitPacketStream(childID)
		require.True(t, ok)
		var last time.Time
		require.NoError(t, relay.downstreamManager.WithPacketStreamRegistration(ctx, childID, contract, func() error {
			last = proc.LastSeen
			return nil
		}))
		return last
	}
	assertNoHandoff := func(t *testing.T, baseline time.Time) {
		t.Helper()
		require.Nil(t, terminalBatch.Load(), "refused batch did not reach the terminal")
		require.Equal(t, baseline, contact(t), "refused batch did not renew relay contact")
		require.Empty(t, relay.downstreamManager.PacketBatchReports())
		require.Empty(t, terminal.downstreamManager.PacketBatchReports())
		require.Zero(t, relay.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
		require.Zero(t, terminal.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	}

	_, err = register(version + 1)
	require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
	legacy, err := register(0)
	require.NoError(t, err)
	require.True(t, legacy.Accepted)
	require.Zero(t, legacy.BestEffortLiveTcpOriginalsVersion)
	legacyRPC := streamregistration.Packet.WithGeneration(ctx, legacy.PacketStreamGeneration)
	_, ready, err := open(t, legacyRPC, origin, version, nil)
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "%v", err)
	require.Nil(t, ready)
	require.Nil(t, terminalOpen.Load())

	current, err := register(version)
	require.NoError(t, err)
	require.True(t, current.Accepted)
	require.Equal(t, version, current.BestEffortLiveTcpOriginalsVersion)
	rpc := streamregistration.Packet.WithGeneration(ctx, current.PacketStreamGeneration)
	baseline := contact(t)
	for _, refused := range []struct {
		name   string
		alter  func(*data.RelayPacketMessage)
		status codes.Code
	}{
		{"origin-without-profile", func(m *data.RelayPacketMessage) { m.LiveTcpOriginalsVersion = 0 }, codes.InvalidArgument},
		{"unselected-version", func(m *data.RelayPacketMessage) { m.LiveTcpOriginalsVersion++ }, codes.FailedPrecondition},
		{"mixed-live-profiles", func(m *data.RelayPacketMessage) {
			m.LiveFragmentOriginalsVersion, m.LiveFragmentOrigin = packetwire.LiveFragmentOriginalsVersion, origin
		}, codes.InvalidArgument},
		{"mixed-replay-profile", func(m *data.RelayPacketMessage) { m.BestEffortReplayOpen = &data.BestEffortReplayRelayOpen{} }, codes.InvalidArgument},
		{"mixed-learned-profile", func(m *data.RelayPacketMessage) { m.LearnedEvidenceVersions = []uint32{1} }, codes.FailedPrecondition},
		{"origin-undelegated-at-relay", func(m *data.RelayPacketMessage) { m.LiveTcpOrigin = "not-delegated" }, codes.PermissionDenied},
	} {
		t.Run(refused.name, func(t *testing.T) {
			_, ready, err := open(t, rpc, origin, version, refused.alter)
			require.Equal(t, refused.status, status.Code(err), "%v", err)
			require.Nil(t, ready)
			require.Nil(t, terminalOpen.Load(), "an invalid local open did not reach the upstream")
			assertNoHandoff(t, baseline)
		})
	}
	_, ready, err = open(t, rpc, onlyNear, version, nil)
	require.Equal(t, codes.PermissionDenied, status.Code(err), "%v", err)
	require.Nil(t, ready)
	require.Equal(t, onlyNear, terminalOpen.Load().GetLiveTcpOrigin(), "upstream delegation is checked before downstream readiness")
	assertNoHandoff(t, baseline)

	admit := func(t *testing.T, captureOrigin string) data.RelayDataService_StreamRelayPacketsClient {
		t.Helper()
		stream, ready, err := open(t, rpc, captureOrigin, version, nil)
		require.NoError(t, err)
		require.NoError(t, streamregistration.Packet.VerifyStream(rpc, stream))
		require.Zero(t, ready.AckSequence)
		require.Equal(t, version, ready.LiveTcpOriginalsVersion)
		require.Zero(t, ready.LiveFragmentOriginalsVersion)
		require.EqualValues(t, 32, ready.RawLinkTypeBits)
		require.Equal(t, packetwire.OriginalPacketViewProfile, ready.PacketViewProfile)
		upstreamOpen := terminalOpen.Load()
		require.Equal(t, relayID, upstreamOpen.GetRelayId())
		require.Equal(t, captureOrigin, upstreamOpen.GetLiveTcpOrigin())
		require.Equal(t, version, upstreamOpen.GetLiveTcpOriginalsVersion())
		return stream
	}
	for _, refused := range badBatches {
		t.Run(refused.origin, func(t *testing.T) {
			stream := admit(t, refused.origin)
			message := &data.RelayPacketMessage{RelayId: childID, ProtocolVersion: 1, Batch: liveTCPOriginalsFixture(t, refused.origin)}
			refused.mutate(message)
			require.NoError(t, stream.Send(message))
			ack, err := stream.Recv()
			require.Equal(t, codes.InvalidArgument, status.Code(err), "%v", err)
			require.Nil(t, ack)
			assertNoHandoff(t, baseline)
		})
	}

	stream := admit(t, origin)
	assertNoHandoff(t, baseline)
	batch := liveTCPOriginalsFixture(t, origin)
	require.NoError(t, stream.Send(&data.RelayPacketMessage{RelayId: childID, ProtocolVersion: 1, Batch: batch}))
	ack, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, batch.Sequence, ack.AckSequence)
	require.Zero(t, ack.LiveTcpOriginalsVersion)
	forwarded := terminalBatch.Load()
	require.Equal(t, relayID, forwarded.GetRelayId())
	require.True(t, proto.Equal(batch, forwarded.GetBatch()), "each original frame and its attribution reach the terminal unchanged")
	require.True(t, contact(t).After(baseline), "a verified batch renews immediate relay contact")
	relayReports, terminalReports := relay.downstreamManager.PacketBatchReports(), terminal.downstreamManager.PacketBatchReports()
	require.Len(t, relayReports, 1)
	require.Len(t, terminalReports, 1)
	require.Equal(t, childID, relayReports[0].PeerId)
	require.Equal(t, relayID, terminalReports[0].PeerId)
	for _, report := range []*management.PacketBatchReport{relayReports[0], terminalReports[0]} {
		require.Equal(t, batch.HunterId, report.SourceId)
		require.Equal(t, batch.Sequence, report.BatchSequence)
		require.NotEmpty(t, report.OwnerEpoch)
	}
	require.Zero(t, relay.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	require.EqualValues(t, 1, terminal.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	require.NoError(t, stream.CloseSend())
	_, err = stream.Recv()
	require.ErrorIs(t, err, io.EOF)
}
