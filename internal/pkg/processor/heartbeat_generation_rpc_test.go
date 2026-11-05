//go:build processor || tap || all

package processor

import (
	"bytes"
	"context"
	"crypto/tls"
	"math"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/heartbeat"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

func heartbeatRPCClient(t *testing.T) (*Processor, management.ManagementServiceClient, context.Context) {
	t.Helper()
	p, err := newTestProcessor(t, Config{ProcessorID: "heartbeat-central", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	pki := newRelayTestPKI(t)
	serverPair, _, _ := pki.identity(t, "heartbeat-central")
	address := serveRelayTestProcessor(t, p, serverPair, pki.pool)
	pair, _, _ := pki.identity(t, "edge")
	connection, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, connection.Close()) })
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	return p, management.NewManagementServiceClient(connection), ctx
}

func TestHeartbeatRPCFencesEstablishedAndDelayedStreamsOnSameMTLSConnection(t *testing.T) {
	p, client, ctx := heartbeatRPCClient(t)
	register := func(id string) *management.RegistrationResponse {
		t.Helper()
		response, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: id, HeartbeatGenerationVersion: heartbeat.Version})
		require.NoError(t, err)
		require.True(t, response.Accepted)
		require.Equal(t, heartbeat.Version, response.HeartbeatGenerationVersion)
		require.Len(t, response.HeartbeatGeneration, heartbeat.GenerationSize)
		return response
	}
	send := func(stream management.ManagementService_HeartbeatClient, id string, generation []byte, health management.HunterStatus, count uint64) {
		t.Helper()
		require.NoError(t, stream.Send(&management.HunterHeartbeat{HunterId: id, HeartbeatGeneration: generation, TimestampNs: math.MaxInt64, Status: health, Stats: &management.HunterStats{PacketsCaptured: count, ProcessorSelection: &management.ProcessorSelectionStatus{State: "connected"}}}))
	}
	assertPending := func() {
		t.Helper()
		response, err := client.GetHunterStatus(ctx, &management.StatusRequest{HunterId: "edge"})
		require.NoError(t, err)
		require.Len(t, response.Hunters, 1)
		require.Equal(t, management.HunterStatus_STATUS_WARNING, response.Hunters[0].Status)
		require.NotNil(t, response.Hunters[0].SourceStatsReported)
		require.False(t, *response.Hunters[0].SourceStatsReported)
		require.Zero(t, response.Hunters[0].Stats.PacketsCaptured)
		require.Nil(t, response.Hunters[0].Stats.ProcessorSelection)
		topology, err := client.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		for _, hunter := range topology.Processor.Hunters {
			if hunter.HunterId == "edge" {
				require.Equal(t, management.HunterStatus_STATUS_WARNING, hunter.Status)
				require.False(t, *hunter.SourceStatsReported)
			}
		}
	}
	first := register("edge")
	established, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	before := time.Now().UnixNano()
	send(established, "edge", first.HeartbeatGeneration, management.HunterStatus_STATUS_ERROR, 7)
	_, err = established.Recv()
	require.NoError(t, err)
	accepted := p.hunterManager.GetAll("edge")[0]
	require.GreaterOrEqual(t, accepted.LastHeartbeat, before)
	require.LessOrEqual(t, accepted.LastHeartbeat, time.Now().UnixNano(), "a sender future timestamp is not receiver freshness")
	// Both streams use the same HTTP/2 connection and authenticated certificate.
	delayed, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	replacement := register("edge")
	require.NotEqual(t, first.HeartbeatGeneration, replacement.HeartbeatGeneration)
	assertPending()
	expected := p.hunterManager.GetAll("edge")[0]
	for _, stream := range []management.ManagementService_HeartbeatClient{established, delayed} {
		send(stream, "edge", first.HeartbeatGeneration, management.HunterStatus_STATUS_HEALTHY, 999)
		_, err = stream.Recv()
		require.Equal(t, codes.FailedPrecondition, status.Code(err))
		require.Equal(t, expected, p.hunterManager.GetAll("edge")[0], "stale reports cannot change health, statistics, freshness or selection")
		assertPending()
	}
	// Missing, oversized and same-length wrong tokens cannot claim the slot.
	wrong := bytes.Clone(replacement.HeartbeatGeneration)
	wrong[0] ^= 0xff
	for _, token := range [][]byte{nil, bytes.Repeat([]byte{1}, heartbeat.GenerationSize-1), bytes.Repeat([]byte{1}, heartbeat.GenerationSize+1), wrong} {
		stream, err := client.Heartbeat(ctx)
		require.NoError(t, err)
		send(stream, "edge", token, management.HunterStatus_STATUS_HEALTHY, 999)
		_, err = stream.Recv()
		require.Equal(t, codes.FailedPrecondition, status.Code(err))
		require.Equal(t, expected, p.hunterManager.GetAll("edge")[0])
	}
	current, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	send(current, "edge", replacement.HeartbeatGeneration, management.HunterStatus_STATUS_ERROR, 9)
	_, err = current.Recv()
	require.NoError(t, err)
	duplicate, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	send(duplicate, "edge", replacement.HeartbeatGeneration, management.HunterStatus_STATUS_HEALTHY, 999)
	_, err = duplicate.Recv()
	require.Equal(t, codes.AlreadyExists, status.Code(err))
	send(current, "edge", replacement.HeartbeatGeneration, management.HunterStatus_STATUS_ERROR, 10)
	_, err = current.Recv()
	require.NoError(t, err, "duplicate cleanup cannot release the current stream")
	other := register("other")
	stable := p.hunterManager.GetAll("edge")[0]
	otherStable := p.hunterManager.GetAll("other")[0]
	send(current, "other", other.HeartbeatGeneration, management.HunterStatus_STATUS_HEALTHY, 999)
	_, err = current.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "an established stream cannot switch its hunter ID and token")
	require.Equal(t, stable, p.hunterManager.GetAll("edge")[0])
	require.Equal(t, otherStable, p.hunterManager.GetAll("other")[0])
	// Release of the rejected stream permits a fresh stream for the same owner.
	resumed, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	send(resumed, "edge", replacement.HeartbeatGeneration, management.HunterStatus_STATUS_HEALTHY, 11)
	_, err = resumed.Recv()
	require.NoError(t, err)
	stable = p.hunterManager.GetAll("edge")[0]
	send(resumed, "edge", first.HeartbeatGeneration, management.HunterStatus_STATUS_HEALTHY, 999)
	_, err = resumed.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "an established stream cannot switch token")
	require.Equal(t, stable, p.hunterManager.GetAll("edge")[0])
	_, err = client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", HeartbeatGenerationVersion: heartbeat.Version + 1})
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Equal(t, stable, p.hunterManager.GetAll("edge")[0], "unsupported negotiation cannot replace the accepted registration")
	unknown, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	send(unknown, "unknown", replacement.HeartbeatGeneration, management.HunterStatus_STATUS_HEALTHY, 999)
	_, err = unknown.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Empty(t, p.hunterManager.GetAll("unknown"))
}

func TestHeartbeatRPCLegacyCompatibilityDoesNotClaimGenerationProof(t *testing.T) {
	p, client, ctx := heartbeatRPCClient(t)
	legacy, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "legacy"})
	require.NoError(t, err)
	require.Zero(t, legacy.HeartbeatGenerationVersion)
	require.Empty(t, legacy.HeartbeatGeneration)
	stream, err := client.Heartbeat(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&management.HunterHeartbeat{HunterId: "legacy", Status: management.HunterStatus_STATUS_HEALTHY}))
	_, err = stream.Recv()
	require.NoError(t, err)
	_, err = client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "legacy"})
	require.NoError(t, err)
	expected := p.hunterManager.GetAll("legacy")[0]
	require.NoError(t, stream.Send(&management.HunterHeartbeat{HunterId: "legacy", Status: management.HunterStatus_STATUS_HEALTHY}))
	_, err = stream.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "even legacy admitted streams are pinned to their original registration")
	require.Equal(t, expected, p.hunterManager.GetAll("legacy")[0])
}
