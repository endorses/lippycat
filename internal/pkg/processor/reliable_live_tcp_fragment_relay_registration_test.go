//go:build processor || tap || all

package processor

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/downstream"
	"github.com/endorses/lippycat/internal/pkg/processor/proxy"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestReliableLiveTCPFragmentRelayRegistrationPinsOptionalCapability(t *testing.T) {
	const origin, relay = "edge.example.test", "relay.example.test"
	p, _ := prepareReplayIngress(t, origin)
	p.downstreamManager = downstream.NewManager(true, "", "", "", false, "")
	p.proxyManager = proxy.NewManager(slog.Default(), p.config.ProcessorID)
	t.Cleanup(func() {
		p.downstreamManager.Shutdown(time.Second)
		p.proxyManager.Shutdown(time.Second)
	})
	peer := replayPeerContext(t.Context(), relay, "relay-leaf")
	const base = packetwire.LiveTCPOriginalsVersion
	offer := &management.ProcessorRegistration{
		ProcessorId: relay, ListenAddress: "127.0.0.1:1",
		RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile,
		PacketStreamRegistrationVersion: streamregistration.Version,
		ReliableLiveTcpOriginalsVersion: base, ReliableLiveTcpOriginalsV2: true,
	}
	for _, test := range []struct {
		name   string
		mutate func(*management.ProcessorRegistration)
	}{
		{"base offer must stay v1", func(req *management.ProcessorRegistration) {
			req.ReliableLiveTcpOriginalsVersion = packetwire.LiveTCPFragmentOriginalsVersion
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
	register := func(ctx context.Context, req *management.ProcessorRegistration, base uint32, v2 bool) *management.ProcessorRegistrationResponse {
		t.Helper()
		response, err := p.RegisterProcessor(ctx, req)
		require.NoError(t, err)
		require.True(t, response.Accepted)
		require.Equal(t, base, response.ReliableLiveTcpOriginalsVersion)
		require.Equal(t, v2, response.ReliableLiveTcpOriginalsV2)
		require.Len(t, response.PacketStreamGeneration, streamregistration.GenerationSize)
		contract := p.downstreamManager.Get(relay).GetForwardingContract()
		require.Equal(t, base, contract.ReliableLiveTCPOriginalsVersion)
		require.Equal(t, v2, contract.ReliableLiveTCPOriginalsV2)
		return response
	}
	register(peer, offer, 0, false)

	p.config.TLSEnabled, p.config.TLSCertFile, p.config.TLSKeyFile = true, "relay-cert", "relay-key"
	transit := upstream.NewManager(upstream.Config{Address: "127.0.0.1:1", TLSEnabled: true}, nil)
	t.Cleanup(transit.Disconnect)
	p.upstreamManager = transit
	register(peer, offer, base, false)
	p.upstreamManager = nil

	// Management registration requires a usable local custody route before it
	// can advertise v2. The signed stream open prepares the store separately.
	p.packetCustody = &packetCustody{}
	register(t.Context(), offer, 0, false)
	register(replayPeerContext(t.Context(), origin, "wrong-relay-leaf"), offer, 0, false)
	missingBase := proto.CloneOf(offer)
	missingBase.ReliableLiveTcpOriginalsVersion = 0
	register(peer, missingBase, 0, false)
	legacy := proto.CloneOf(offer)
	legacy.ReliableLiveTcpOriginalsV2 = false
	register(peer, legacy, base, false)
	selected := register(peer, offer, base, true)
	require.Zero(t, selected.OfflineProvenanceVersion)
	md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(peer, selected.PacketStreamGeneration))
	ctx := metadata.NewIncomingContext(peer, md)
	owner, pinned, err := p.downstreamManager.PinPacketOpen(ctx, relay, lossPeerFingerprint(peer))
	require.NoError(t, err)
	require.True(t, pinned.ReliableLiveTCPOriginalsV2)

	mixed := proto.CloneOf(offer)
	mixed.OfflineProvenanceVersion = packetwire.OfflineProvenanceVersion
	mixed.ReliableOfflineTcpOriginalsVersion = packetwire.OfflineTCPOriginalsVersion
	mixed.ReliableOfflineTcpOriginalsV2 = true
	both := register(peer, mixed, base, true)
	require.True(t, both.ReliableOfflineTcpOriginalsV2)
	_, _, err = p.downstreamManager.PinPacketOpen(ctx, relay, lossPeerFingerprint(peer))
	require.Equal(t, codes.Aborted, status.Code(err))
	select {
	case <-owner.Retired():
	default:
		t.Fatal("replacement left the old reliable live v2 registration active")
	}
	register(peer, legacy, base, false)
	require.True(t, pinned.ReliableLiveTCPOriginalsV2)
}
