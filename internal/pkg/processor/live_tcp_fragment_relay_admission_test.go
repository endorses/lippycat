//go:build processor || tap || all

package processor

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/downstream"
	"github.com/endorses/lippycat/internal/pkg/processor/proxy"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestLiveTCPFragmentRelayPinsNegotiationAndDelegation(t *testing.T) {
	const origin, relay = "edge.example.test", "relay.example.test"
	p, _ := prepareReplayIngress(t, origin)
	p.config.RelayOrigins = map[string][]string{relay: {origin}}
	p.downstreamManager = downstream.NewManager(true, "", "", "", false, "")
	p.downstreamManager.ConfigurePacketBatchReportOrigins(p.config.RelayOrigins)
	p.proxyManager = proxy.NewManager(slog.Default(), p.config.ProcessorID)
	t.Cleanup(func() {
		p.downstreamManager.Shutdown(time.Second)
		p.proxyManager.Shutdown(time.Second)
	})
	peer := replayPeerContext(t.Context(), relay, "relay-leaf")
	offer := &management.ProcessorRegistration{
		ProcessorId: relay, ListenAddress: "127.0.0.1:1",
		RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile,
		PacketStreamRegistrationVersion:   streamregistration.Version,
		BestEffortLiveTcpOriginalsVersion: packetwire.LiveTCPOriginalsVersion,
		BestEffortLiveTcpOriginalsV2:      true,
	}
	for _, test := range []struct {
		name   string
		mutate func(*management.ProcessorRegistration)
	}{
		{"base offer must stay v1", func(req *management.ProcessorRegistration) {
			req.BestEffortLiveTcpOriginalsVersion = packetwire.LiveTCPFragmentOriginalsVersion
		}},
		{"legacy packet registration", func(req *management.ProcessorRegistration) { req.PacketStreamRegistrationVersion = 0 }},
		{"invalid link width", func(req *management.ProcessorRegistration) { req.RawLinkTypeBits = 16 }},
		{"no original view", func(req *management.ProcessorRegistration) { req.PacketViewProfile = 0 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := proto.CloneOf(offer)
			test.mutate(invalid)
			_, err := p.RegisterProcessor(peer, invalid)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			require.Nil(t, p.downstreamManager.Get(relay))
		})
	}
	unverified, err := p.RegisterProcessor(t.Context(), offer)
	require.NoError(t, err)
	require.True(t, unverified.Accepted)
	require.False(t, unverified.BestEffortLiveTcpOriginalsV2)
	require.Zero(t, unverified.BestEffortLiveTcpOriginalsVersion)
	missingBase := proto.CloneOf(offer)
	missingBase.BestEffortLiveTcpOriginalsVersion = 0
	ordinaryRegistration, err := p.RegisterProcessor(peer, missingBase)
	require.NoError(t, err)
	require.True(t, ordinaryRegistration.Accepted)
	require.False(t, ordinaryRegistration.BestEffortLiveTcpOriginalsV2)
	require.Zero(t, ordinaryRegistration.BestEffortLiveTcpOriginalsVersion)

	register := func(v2 bool) context.Context {
		t.Helper()
		req := proto.CloneOf(offer)
		req.BestEffortLiveTcpOriginalsV2 = v2
		response, err := p.RegisterProcessor(peer, req)
		require.NoError(t, err)
		require.True(t, response.Accepted)
		require.Equal(t, v2, response.BestEffortLiveTcpOriginalsV2)
		require.Equal(t, packetwire.LiveTCPOriginalsVersion, response.BestEffortLiveTcpOriginalsVersion)
		require.Len(t, response.PacketStreamGeneration, streamregistration.GenerationSize)
		md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(peer, response.PacketStreamGeneration))
		return metadata.NewIncomingContext(peer, md)
	}
	open := &data.RelayPacketMessage{
		RelayId: relay, ProtocolVersion: 1, RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile,
		LiveTcpOriginalsVersion: packetwire.LiveTCPFragmentOriginalsVersion, LiveTcpOrigin: origin,
	}
	run := func(ctx context.Context, open *data.RelayPacketMessage, batches ...*data.PacketBatch) (*terminalReplayRelayStream, error) {
		t.Helper()
		stream := &terminalReplayRelayStream{ctx: ctx, messages: []*data.RelayPacketMessage{open}}
		for _, batch := range batches {
			stream.messages = append(stream.messages, &data.RelayPacketMessage{RelayId: relay, ProtocolVersion: 1, Batch: batch})
		}
		return stream, p.StreamRelayPackets(stream)
	}
	v1 := register(false)
	stream, err := run(v1, open)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Empty(t, stream.controls)

	v2 := register(true)
	stream, err = run(v1, open)
	require.Equal(t, codes.Aborted, status.Code(err))
	require.Empty(t, stream.controls)
	denied := proto.CloneOf(open)
	denied.LiveTcpOrigin = "undelegated.example.test"
	stream, err = run(v2, denied)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Empty(t, stream.controls)
	learned := proto.CloneOf(open)
	learned.LearnedEvidenceVersions = []uint32{1}
	stream, err = run(v2, learned)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Empty(t, stream.controls)

	legacyData := liveTCPOriginalsFixture(t, origin)
	stream, err = run(v2, open, legacyData)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Len(t, stream.controls, 1)
	require.Equal(t, packetwire.LiveTCPFragmentOriginalsVersion, stream.controls[0].LiveTcpOriginalsVersion)
	require.Empty(t, p.downstreamManager.PacketBatchReports())
	require.Zero(t, p.packetWorkSnapshot().GetProcessedPacketProducts())

	v2Data := proto.CloneOf(legacyData)
	v2Data.Packets[0].LiveTcpOriginals.Version = packetwire.LiveTCPFragmentOriginalsVersion
	stream, err = run(v2, open, v2Data)
	require.NoError(t, err)
	require.Len(t, stream.controls, 2)
	require.Equal(t, packetwire.LiveTCPFragmentOriginalsVersion, stream.controls[0].LiveTcpOriginalsVersion)
	require.Zero(t, stream.controls[0].AckSequence)
	require.Equal(t, v2Data.Sequence, stream.controls[1].AckSequence)
	require.Len(t, p.downstreamManager.PacketBatchReports(), 1)
	require.EqualValues(t, 1, p.packetWorkSnapshot().GetProcessedPacketProducts())
	require.Zero(t, p.hunterManager.GetAll(origin)[0].PacketsReceived)

	legacyOpen := proto.CloneOf(open)
	legacyOpen.LiveTcpOriginalsVersion = packetwire.LiveTCPOriginalsVersion
	stream, err = run(v2, legacyOpen, legacyData)
	require.NoError(t, err)
	require.Len(t, stream.controls, 2)
	require.Equal(t, packetwire.LiveTCPOriginalsVersion, stream.controls[0].LiveTcpOriginalsVersion)
	require.Equal(t, legacyData.Sequence, stream.controls[1].AckSequence)
	require.EqualValues(t, 2, p.packetWorkSnapshot().GetProcessedPacketProducts())

	stream, err = run(register(false), open)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Empty(t, stream.controls)
	require.Empty(t, p.downstreamManager.PacketBatchReports())
}
