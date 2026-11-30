//go:build processor || tap || all

package processor

import (
	"context"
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
	"google.golang.org/grpc/status"
)

func idlePacketStream[M, C any](t *testing.T, ctx context.Context, stream grpc.BidiStreamingClient[M, C], open *M) func() error {
	t.Helper()
	require.NoError(t, stream.Send(open))
	_, err := stream.Recv()
	require.NoError(t, err)
	header, err := stream.Header()
	require.NoError(t, err)
	require.NoError(t, streamregistration.Packet.VerifyConfirmation(ctx, header))
	return func() error {
		_, err := stream.Recv()
		return err
	}
}

func TestIdlePacketStreamsReleaseReplacedRegistration(t *testing.T) {
	pki := newRelayTestPKI(t)
	server, cert, key := pki.identity(t, "central")
	config := reliableMediaConfiguration(t, pki, cert, key)
	config.MediaRules = MediaRulesConfig{}
	config.RelayOrigins = map[string][]string{"relay": {"edge"}}
	p, err := newTestProcessor(t, config)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	f := eventRegistrationFixture{p: p, pki: pki, address: serveRelayTestProcessor(t, p, server, pki.pool), ctx: ctx}
	edge, _, _ := pki.identity(t, "edge")
	relay, _, _ := pki.identity(t, "relay")
	edgeConn, relayConn := f.dial(t, edge), f.dial(t, relay)
	registerEdge := func() context.Context {
		t.Helper()
		reply, err := management.NewManagementServiceClient(edgeConn).RegisterHunter(ctx, &management.HunterRegistration{
			HunterId: "edge", PacketStreamRegistrationVersion: streamregistration.Version,
			PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		})
		require.NoError(t, err)
		require.True(t, reply.Accepted)
		require.EqualValues(t, streamregistration.Version, reply.PacketStreamRegistrationVersion)
		return streamregistration.Packet.WithGeneration(ctx, reply.PacketStreamGeneration)
	}
	edgeCtx := registerEdge()
	relayReg, err := management.NewManagementServiceClient(relayConn).RegisterProcessor(ctx, &management.ProcessorRegistration{
		ProcessorId: "relay", ListenAddress: "127.0.0.1:1", PacketStreamRegistrationVersion: streamregistration.Version,
	})
	require.NoError(t, err)
	require.True(t, relayReg.Accepted)
	require.EqualValues(t, streamregistration.Version, relayReg.PacketStreamRegistrationVersion)
	relayCtx := streamregistration.Packet.WithGeneration(ctx, relayReg.PacketStreamGeneration)

	live, err := data.NewDataServiceClient(edgeConn).StreamPackets(edgeCtx)
	require.NoError(t, err)
	replayOpen, err := (packetwire.BestEffortReplayIdentity{ProducerSessionID: "session", CaptureEpoch: "pass"}).OpenBatch("edge")
	require.NoError(t, err)
	replay, err := data.NewDataServiceClient(edgeConn).StreamPackets(edgeCtx)
	require.NoError(t, err)
	relayed, err := data.NewRelayDataServiceClient(relayConn).StreamRelayPackets(relayCtx)
	require.NoError(t, err)
	custody, err := data.NewReliablePacketServiceClient(edgeConn).StreamReliablePackets(edgeCtx)
	require.NoError(t, err)
	relayCustody, err := data.NewReliablePacketServiceClient(relayConn).StreamReliablePackets(relayCtx)
	require.NoError(t, err)
	id := &data.RawPacketIdentity{
		SourceId: "edge", ProducerSessionId: "capture", CaptureEpoch: "retained", DestinationId: "central", AckScope: "central",
	}
	old := map[string]func() error{
		"live":           idlePacketStream(t, edgeCtx, live, &data.PacketBatch{HunterId: "edge"}),
		"replay":         idlePacketStream(t, edgeCtx, replay, replayOpen),
		"relay":          idlePacketStream(t, relayCtx, relayed, &data.RelayPacketMessage{ProtocolVersion: 1, RelayId: "relay"}),
		"reliable":       idlePacketStream(t, edgeCtx, custody, &data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id}),
		"reliable-relay": idlePacketStream(t, relayCtx, relayCustody, &data.ReliablePacketMessage{ProtocolVersion: 1, RelayId: "relay", Identity: id}),
	}

	// The old replay has supplied neither more data nor EOF. Reconnect the exact
	// same pass immediately without first reading the old RPC's termination.
	fresh := registerEdge()
	successor, err := data.NewDataServiceClient(edgeConn).StreamPackets(fresh)
	require.NoError(t, err)
	finish := idlePacketStream(t, fresh, successor, replayOpen)
	p.downstreamManager.Unregister("relay")
	for route, receive := range old {
		require.Equal(t, codes.Aborted, status.Code(receive()), route)
	}
	require.NoError(t, successor.CloseSend())
	require.ErrorIs(t, finish(), io.EOF)
	require.Empty(t, p.hunterManager.PacketBatchReports())
	require.Zero(t, p.packetCustody.store.Stats().Sessions)
}
