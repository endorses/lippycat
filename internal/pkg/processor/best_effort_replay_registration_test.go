//go:build processor || tap || all

package processor

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestReplacedReplayCannotClaimFirstPhysicalEpochOrSealPass(t *testing.T) {
	const source = "edge.example.test"
	p, _ := prepareReplayIngress(t, source)
	ctx := replayPeerContext(t.Context(), source, "peer-1")
	register := func() (context.Context, *hunter.PacketStreamContract) {
		t.Helper()
		response, err := p.RegisterHunter(ctx, &management.HunterRegistration{
			HunterId: source, PacketStreamRegistrationVersion: streamregistration.Version,
			PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		})
		require.NoError(t, err)
		require.True(t, response.Accepted)
		require.EqualValues(t, streamregistration.Version, response.PacketStreamRegistrationVersion)
		md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(ctx, response.PacketStreamGeneration))
		rpc := metadata.NewIncomingContext(ctx, md)
		owner, err := p.hunterManager.PinPacketOpen(rpc, source, lossPeerFingerprint(rpc))
		require.NoError(t, err)
		return rpc, owner
	}
	id := packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "pass"}
	pass := &bestEffortReplayPass{identity: id, attached: true}
	batch := func(physical string) *data.PacketBatch {
		packet := preparedCallPacket(t, "historical", 0, 0, 0)
		packet.OfflineProvenance.CaptureEpoch = physical
		return &data.PacketBatch{
			HunterId: source, ProducerSessionId: id.ProducerSessionID, CaptureEpoch: id.CaptureEpoch,
			Sequence: 1, Packets: []*data.CapturedPacket{packet},
		}
	}

	// Delay the final admission step after the receive loop has already
	// validated the old registration. Both queued data and EOF can reach it.
	oldCtx, old := register()
	require.NoError(t, p.checkBestEffortReplayStream(oldCtx, source, old))
	freshCtx, fresh := register()
	require.Equal(t, codes.Aborted, status.Code(p.acceptBestEffortReplayBatch(oldCtx, source, old, pass, batch("refused"), time.Now())))
	require.Equal(t, codes.Aborted, status.Code(pass.finishStream(oldCtx, p.replayAdmission(oldCtx, source, old))))
	require.Nil(t, pass.capture)
	require.Empty(t, pass.physicalEpoch)
	require.False(t, pass.sealed)
	require.False(t, pass.finished)
	require.Empty(t, p.preparedBestEffort)
	require.Zero(t, p.hunterManager.GetAll(source)[0].PacketsReceived)

	require.NoError(t, p.acceptBestEffortReplayBatch(freshCtx, source, fresh, pass, batch("accepted"), time.Now()))
	require.Equal(t, "accepted", pass.physicalEpoch)
	require.EqualValues(t, 1, pass.last)
	require.EqualValues(t, 1, p.hunterManager.GetAll(source)[0].PacketsReceived)
	require.NoError(t, pass.finishStream(freshCtx, p.replayAdmission(freshCtx, source, fresh)))
	require.True(t, pass.finished)
	require.Empty(t, p.preparedBestEffort)
}
