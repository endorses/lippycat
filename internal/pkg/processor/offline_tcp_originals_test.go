//go:build all || processor || tap

package processor

import (
	"context"
	"testing"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestOfflineTCPOriginalsPinAuthenticatedPacketReplay(t *testing.T) {
	const hunterID = "edge.example.test"
	p, _ := prepareReplayIngress(t, hunterID)
	peer := replayPeerContext(t.Context(), hunterID, "tcp-replay-leaf")
	offer := &management.HunterRegistration{
		HunterId: hunterID, PacketStreamRegistrationVersion: streamregistration.Version,
		PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		OfflineTcpOriginalsVersion: packetwire.OfflineTCPOriginalsVersion,
	}
	_, err := p.RegisterHunter(t.Context(), offer)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	offer.PacketStreamRegistrationVersion = 0
	_, err = p.RegisterHunter(peer, offer)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	offer.PacketStreamRegistrationVersion = streamregistration.Version
	register := func() context.Context {
		t.Helper()
		registration, err := p.RegisterHunter(peer, offer)
		require.NoError(t, err)
		require.Equal(t, offer.OfflineTcpOriginalsVersion, registration.OfflineTcpOriginalsVersion)
		md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(peer, registration.PacketStreamGeneration))
		return metadata.NewIncomingContext(peer, md)
	}
	ctx := register()
	live := &mockStreamPacketsServer{ctx: ctx, recvBatches: []*data.PacketBatch{{HunterId: hunterID}}}
	require.Equal(t, codes.FailedPrecondition, status.Code(p.StreamPackets(live)))
	require.Empty(t, live.sentControls)

	id := packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "pass"}
	open, err := id.OpenBatch(hunterID)
	require.NoError(t, err)
	packet := preparedCallPacket(t, "with-invalid-physical-records", 0, 0, 0)
	packet.OfflineTcpOriginals = &data.OfflineTCPOriginals{Version: packetwire.OfflineTCPOriginalsVersion}
	wire := &data.PacketBatch{
		HunterId: hunterID, ProducerSessionId: id.ProducerSessionID, CaptureEpoch: id.CaptureEpoch,
		Sequence: 1, Packets: []*data.CapturedPacket{packet},
	}
	stream := &mockStreamPacketsServer{ctx: ctx, recvBatches: []*data.PacketBatch{open, wire}}
	require.Equal(t, codes.InvalidArgument, status.Code(p.StreamPackets(stream)))
	require.Len(t, stream.sentControls, 1)
	require.Zero(t, stream.sentControls[0].AckSequence)
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, stream.sentControls[0].OfflineTcpOriginalsVersion)
	pass := p.bestEffortReplay.passes[hunterID]
	require.NotNil(t, pass)
	require.Zero(t, pass.last)
	require.Nil(t, pass.capture)
	require.Zero(t, p.hunterManager.GetAll(hunterID)[0].PacketsReceived)

	offer.OfflineTcpOriginalsVersion = 0
	downgrade := &mockStreamPacketsServer{ctx: register(), recvBatches: []*data.PacketBatch{open}}
	require.Equal(t, codes.FailedPrecondition, status.Code(p.StreamPackets(downgrade)))
	require.Empty(t, downgrade.sentControls)
	require.Empty(t, p.preparedBestEffort)
}

func TestDirectOfflineTCPOriginalsPinVersionBeforeReceipt(t *testing.T) {
	const hunterID = "edge.example.test"
	p, _ := prepareReplayIngress(t, hunterID)
	peer := replayPeerContext(t.Context(), hunterID, "direct-tcp-replay-leaf")
	offer := &management.HunterRegistration{
		HunterId: hunterID, PacketStreamRegistrationVersion: streamregistration.Version,
		PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		OfflineTcpOriginalsVersion: packetwire.OfflineTCPFragmentOriginalsVersion,
	}
	_, err := p.RegisterHunter(t.Context(), offer)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	offer.ReliableOfflineTcpOriginals = true
	_, err = p.RegisterHunter(peer, offer)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	offer.ReliableOfflineTcpOriginals = false
	offer.FragmentOriginalsVersion = packetwire.FragmentOriginalsVersion
	_, err = p.RegisterHunter(peer, offer)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	offer.FragmentOriginalsVersion = 0
	registration, err := p.RegisterHunter(peer, offer)
	require.NoError(t, err)
	require.Equal(t, packetwire.OfflineTCPFragmentOriginalsVersion, registration.OfflineTcpOriginalsVersion)
	md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(peer, registration.PacketStreamGeneration))
	ctx := metadata.NewIncomingContext(peer, md)
	live := &mockStreamPacketsServer{ctx: ctx, recvBatches: []*data.PacketBatch{{HunterId: hunterID}}}
	require.Equal(t, codes.FailedPrecondition, status.Code(p.StreamPackets(live)))
	require.Empty(t, live.sentControls)

	id := packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "pass"}
	open, err := id.OpenBatch(hunterID)
	require.NoError(t, err)
	packet := preparedCallPacket(t, "with-invalid-physical-records", 0, 0, 0)
	packet.OfflineTcpOriginals = &data.OfflineTCPOriginals{Version: packetwire.OfflineTCPOriginalsVersion}
	wire := &data.PacketBatch{
		HunterId: hunterID, ProducerSessionId: id.ProducerSessionID, CaptureEpoch: id.CaptureEpoch,
		Sequence: 1, Packets: []*data.CapturedPacket{packet},
	}
	stream := &mockStreamPacketsServer{ctx: ctx, recvBatches: []*data.PacketBatch{open, wire}}
	require.Equal(t, codes.InvalidArgument, status.Code(p.StreamPackets(stream)))
	require.Len(t, stream.sentControls, 1)
	require.Zero(t, stream.sentControls[0].AckSequence)
	require.Equal(t, packetwire.OfflineTCPFragmentOriginalsVersion, stream.sentControls[0].OfflineTcpOriginalsVersion)
	pass := p.bestEffortReplay.passes[hunterID]
	require.NotNil(t, pass)
	require.Zero(t, pass.last)
	require.Nil(t, pass.capture)
	require.Zero(t, p.hunterManager.GetAll(hunterID)[0].PacketsReceived)
}
