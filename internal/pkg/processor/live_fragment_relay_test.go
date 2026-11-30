//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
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

func TestBestEffortLiveFragmentRelayBindsOriginAndRepresentation(t *testing.T) {
	const origin, relay, receiver = "edge", "relay", "central"
	pki := newRelayTestPKI(t)
	serverPair, cert, key := pki.identity(t, receiver)
	clientPair, _, _ := pki.identity(t, relay)
	p, err := newTestProcessor(t, Config{
		ProcessorID: receiver, ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: cert, TLSKeyFile: key,
		RelayOrigins: map[string][]string{relay: {origin, "also-delegated"}},
	})
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, p, serverPair, pki.pool)
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{clientPair}, RootCAs: pki.pool})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	register := func() context.Context {
		t.Helper()
		response, err := management.NewManagementServiceClient(conn).RegisterProcessor(ctx, &management.ProcessorRegistration{
			ProcessorId: relay, ListenAddress: "127.0.0.1:0", RawLinkTypeBits: 32, PacketViewProfile: 1, PacketStreamRegistrationVersion: 1,
			BestEffortLiveFragmentOriginalsVersion: packetwire.LiveFragmentOriginalsVersion,
		})
		require.NoError(t, err)
		require.True(t, response.Accepted)
		require.Equal(t, packetwire.LiveFragmentOriginalsVersion, response.BestEffortLiveFragmentOriginalsVersion)
		return streamregistration.Packet.WithGeneration(ctx, response.PacketStreamGeneration)
	}
	open := func(ctx context.Context, requestedOrigin string, version uint32) (data.RelayDataService_StreamRelayPacketsClient, *data.StreamControl, error) {
		t.Helper()
		stream, err := data.NewRelayDataServiceClient(conn).StreamRelayPackets(ctx)
		require.NoError(t, err)
		require.NoError(t, stream.Send(&data.RelayPacketMessage{
			RelayId: relay, ProtocolVersion: 1, RawLinkTypeBits: 32, PacketViewProfile: 1,
			LiveFragmentOriginalsVersion: version, LiveFragmentOrigin: requestedOrigin,
		}))
		ready, err := stream.Recv()
		return stream, ready, err
	}
	rpc := register()
	_, _, err = open(rpc, "other", 1)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	_, _, err = open(rpc, origin, 0)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	wire, _ := liveFragmentFixture(t, origin, 1)
	ordinary, ready, err := open(rpc, "", 0)
	require.NoError(t, err)
	require.Zero(t, ready.LiveFragmentOriginalsVersion)
	require.NoError(t, ordinary.Send(&data.RelayPacketMessage{RelayId: relay, ProtocolVersion: 1, Batch: wire}))
	_, err = ordinary.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	for _, refused := range []struct {
		change func(*data.RelayPacketMessage)
		code   codes.Code
	}{
		{func(m *data.RelayPacketMessage) { m.Batch.HunterId = "also-delegated" }, codes.InvalidArgument},
		{func(m *data.RelayPacketMessage) { m.LiveFragmentOrigin = origin }, codes.InvalidArgument},
		{func(m *data.RelayPacketMessage) { m.LiveFragmentOriginalsVersion = 1 }, codes.InvalidArgument},
		{func(m *data.RelayPacketMessage) {
			data := m.Batch.Packets[0].LiveFragmentOriginals.Records[0].Data
			data[len(data)-1] ^= 0xff
		}, codes.InvalidArgument},
	} {
		stream, ready, err := open(rpc, origin, 1)
		require.NoError(t, err)
		require.EqualValues(t, 1, ready.LiveFragmentOriginalsVersion)
		require.NoError(t, streamregistration.Packet.VerifyStream(rpc, stream))
		bad := &data.RelayPacketMessage{RelayId: relay, ProtocolVersion: 1, Batch: proto.CloneOf(wire)}
		refused.change(bad)
		require.NoError(t, stream.Send(bad))
		_, err = stream.Recv()
		require.Equal(t, refused.code, status.Code(err), "%v", err)
		require.Zero(t, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	}

	stream, _, err := open(rpc, origin, 1)
	require.NoError(t, err)
	_, _, err = open(rpc, origin, 1)
	require.Equal(t, codes.Aborted, status.Code(err))
	require.NoError(t, stream.Send(&data.RelayPacketMessage{RelayId: relay, ProtocolVersion: 1, Batch: wire}))
	ack, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, wire.Sequence, ack.AckSequence)
	require.Zero(t, ack.LiveFragmentOriginalsVersion)
	require.EqualValues(t, 1, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	_ = register()
	_, err = stream.Recv()
	require.Equal(t, codes.Aborted, status.Code(err))
}
