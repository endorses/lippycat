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

func TestReliableOfflineTCPFragmentRelayRegistrationPinsOptionalCapability(t *testing.T) {
	const origin, relay = "edge.example.test", "relay.example.test"
	p, _ := prepareReplayIngress(t, origin)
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
		ReliableOfflineTcpOriginalsVersion: packetwire.OfflineTCPOriginalsVersion,
		ReliableOfflineTcpOriginalsV2:      true,
	}
	for _, test := range []struct {
		name   string
		mutate func(*management.ProcessorRegistration)
	}{
		{"base offer must stay v1", func(req *management.ProcessorRegistration) {
			req.ReliableOfflineTcpOriginalsVersion = packetwire.OfflineTCPFragmentOriginalsVersion
		}},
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
	register := func(ctx context.Context, req *management.ProcessorRegistration, base uint32, v2 bool) *management.ProcessorRegistrationResponse {
		t.Helper()
		response, err := p.RegisterProcessor(ctx, req)
		require.NoError(t, err)
		require.True(t, response.Accepted)
		require.Equal(t, base, response.ReliableOfflineTcpOriginalsVersion)
		require.Equal(t, v2, response.ReliableOfflineTcpOriginalsV2)
		require.Len(t, response.PacketStreamGeneration, streamregistration.GenerationSize)
		contract := p.downstreamManager.Get(relay).GetForwardingContract()
		require.Equal(t, base, contract.ReliableOfflineTCPOriginalsVersion)
		require.Equal(t, v2, contract.ReliableOfflineTCPOriginalsV2)
		return response
	}
	register(peer, offer, 0, false)

	// An unconnected transit relay can publish its base capability. Version 2
	// requires the exact selected capability of its current upstream route.
	p.config.TLSEnabled, p.config.TLSCertFile, p.config.TLSKeyFile = true, "relay-cert", "relay-key"
	transit := upstream.NewManager(upstream.Config{Address: "127.0.0.1:1", TLSEnabled: true}, nil)
	t.Cleanup(transit.Disconnect)
	p.upstreamManager = transit
	register(peer, offer, packetwire.OfflineTCPOriginalsVersion, false)
	p.upstreamManager = nil

	// No custody operations occur in management registration.
	p.packetCustody = &packetCustody{}
	register(t.Context(), offer, 0, false)
	missingBase := proto.CloneOf(offer)
	missingBase.ReliableOfflineTcpOriginalsVersion = 0
	register(peer, missingBase, 0, false)

	legacy := proto.CloneOf(offer)
	legacy.ReliableOfflineTcpOriginalsV2 = false
	register(peer, legacy, packetwire.OfflineTCPOriginalsVersion, false)
	selected := register(peer, offer, packetwire.OfflineTCPOriginalsVersion, true)
	md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(peer, selected.PacketStreamGeneration))
	ctx := metadata.NewIncomingContext(peer, md)
	owner, pinned, err := p.downstreamManager.PinPacketOpen(ctx, relay, lossPeerFingerprint(peer))
	require.NoError(t, err)
	require.True(t, pinned.ReliableOfflineTCPOriginalsV2)

	register(peer, legacy, packetwire.OfflineTCPOriginalsVersion, false)
	_, _, err = p.downstreamManager.PinPacketOpen(ctx, relay, lossPeerFingerprint(peer))
	require.Equal(t, codes.Aborted, status.Code(err))
	require.True(t, pinned.ReliableOfflineTCPOriginalsV2)
	select {
	case <-owner.Retired():
	default:
		t.Fatal("replacement left the old reliable v2 registration active")
	}
}
