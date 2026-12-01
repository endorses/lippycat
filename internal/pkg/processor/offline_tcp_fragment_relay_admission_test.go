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

func TestOfflineTCPFragmentReplayRelayPinsNegotiationAndDelegation(t *testing.T) {
	const origin, relay = "edge.example.test", "relay.example.test"
	p, _ := prepareReplayIngress(t, origin)
	p.config.RelayOrigins = map[string][]string{relay: {origin}}
	p.downstreamManager = downstream.NewManager(true, "", "", "", false, "")
	p.proxyManager = proxy.NewManager(slog.Default(), p.config.ProcessorID)
	t.Cleanup(func() {
		p.downstreamManager.Shutdown(time.Second)
		p.proxyManager.Shutdown(time.Second)
	})
	peer := replayPeerContext(t.Context(), relay, "relay-leaf")
	offer := &management.ProcessorRegistration{
		ProcessorId: relay, ListenAddress: "127.0.0.1:1",
		RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile,
		OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion, PacketStreamRegistrationVersion: streamregistration.Version,
		BestEffortReplayRelayVersion: packetwire.BestEffortReplayRelayVersion, OfflineTcpOriginalsVersion: packetwire.OfflineTCPOriginalsVersion,
		BestEffortOfflineTcpOriginalsV2: true,
	}
	for _, test := range []struct {
		name   string
		mutate func(*management.ProcessorRegistration)
	}{
		{"base offer must stay v1", func(req *management.ProcessorRegistration) {
			req.OfflineTcpOriginalsVersion = packetwire.OfflineTCPFragmentOriginalsVersion
		}},
		{"no finite relay", func(req *management.ProcessorRegistration) { req.BestEffortReplayRelayVersion = 0 }},
		{"legacy packet registration", func(req *management.ProcessorRegistration) { req.PacketStreamRegistrationVersion = 0 }},
		{"invalid link width", func(req *management.ProcessorRegistration) { req.RawLinkTypeBits = 16 }},
		{"no file provenance", func(req *management.ProcessorRegistration) { req.OfflineProvenanceVersion = 0 }},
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
	require.False(t, unverified.BestEffortOfflineTcpOriginalsV2)
	require.Zero(t, unverified.OfflineTcpOriginalsVersion)
	require.Zero(t, unverified.BestEffortReplayRelayVersion)
	missingBase := proto.CloneOf(offer)
	missingBase.OfflineTcpOriginalsVersion = 0
	ordinaryRegistration, err := p.RegisterProcessor(peer, missingBase)
	require.NoError(t, err)
	require.True(t, ordinaryRegistration.Accepted)
	require.False(t, ordinaryRegistration.BestEffortOfflineTcpOriginalsV2)
	require.Zero(t, ordinaryRegistration.OfflineTcpOriginalsVersion)
	require.Equal(t, packetwire.BestEffortReplayRelayVersion, ordinaryRegistration.BestEffortReplayRelayVersion)

	register := func(v2 bool) context.Context {
		t.Helper()
		req := proto.CloneOf(offer)
		req.BestEffortOfflineTcpOriginalsV2 = v2
		response, err := p.RegisterProcessor(peer, req)
		require.NoError(t, err)
		require.True(t, response.Accepted)
		require.Equal(t, v2, response.BestEffortOfflineTcpOriginalsV2)
		require.Equal(t, packetwire.OfflineTCPOriginalsVersion, response.OfflineTcpOriginalsVersion)
		require.Equal(t, packetwire.BestEffortReplayRelayVersion, response.BestEffortReplayRelayVersion)
		require.Len(t, response.PacketStreamGeneration, streamregistration.GenerationSize)
		md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(peer, response.PacketStreamGeneration))
		return metadata.NewIncomingContext(peer, md)
	}
	open := &data.BestEffortReplayRelayOpen{
		Origin: origin, ProducerSessionId: "sender", CaptureEpoch: "fragmented-tcp-pass", OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		OfflineTcpOriginalsVersion: packetwire.OfflineTCPFragmentOriginalsVersion,
	}
	run := func(ctx context.Context, open *data.BestEffortReplayRelayOpen) (*terminalReplayRelayStream, error) {
		t.Helper()
		stream := &terminalReplayRelayStream{ctx: ctx, messages: []*data.RelayPacketMessage{{
			RelayId: relay, ProtocolVersion: 1, RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile,
			BestEffortReplayOpen: open,
		}}}
		return stream, p.StreamRelayPackets(stream)
	}
	v1 := register(false)
	stream, err := run(v1, open)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Empty(t, stream.controls)
	require.Empty(t, p.bestEffortReplay.passes)

	v2 := register(true)
	stream, err = run(v1, open)
	require.Equal(t, codes.Aborted, status.Code(err))
	require.Empty(t, stream.controls)
	denied := proto.CloneOf(open)
	denied.Origin = "undelegated.example.test"
	stream, err = run(v2, denied)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Empty(t, stream.controls)
	require.Empty(t, p.bestEffortReplay.passes)

	stream, err = run(v2, open)
	require.NoError(t, err)
	require.Len(t, stream.controls, 1)
	require.Equal(t, packetwire.OfflineTCPFragmentOriginalsVersion, stream.controls[0].OfflineTcpOriginalsVersion)
	require.Zero(t, stream.controls[0].AckSequence)
	require.True(t, p.bestEffortReplay.passes[origin].finished)

	ordinary := proto.CloneOf(open)
	ordinary.CaptureEpoch = "ordinary-tcp-pass"
	ordinary.OfflineTcpOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
	stream, err = run(v2, ordinary)
	require.NoError(t, err)
	require.Len(t, stream.controls, 1)
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, stream.controls[0].OfflineTcpOriginalsVersion)

	open.CaptureEpoch = "requires-fresh-offer"
	stream, err = run(register(false), open)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Empty(t, stream.controls)
	require.Equal(t, ordinary.CaptureEpoch, p.bestEffortReplay.passes[origin].identity.CaptureEpoch)
}
