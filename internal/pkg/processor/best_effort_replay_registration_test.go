//go:build processor || tap || all

package processor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/downstream"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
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
	oldIngress := p.directBestEffortReplayIngress(oldCtx, source, old, sha256.Sum256([]byte("peer-1")))
	require.NoError(t, p.checkBestEffortReplayStream(oldCtx, oldIngress.admit))
	freshCtx, fresh := register()
	freshIngress := p.directBestEffortReplayIngress(freshCtx, source, fresh, sha256.Sum256([]byte("peer-1")))
	require.Equal(t, codes.Aborted, status.Code(p.acceptBestEffortReplayBatch(oldCtx, oldIngress, pass, batch("refused"), time.Now())))
	require.Equal(t, codes.Aborted, status.Code(pass.finishStream(oldCtx, p.replayAdmission(oldCtx, source, old))))
	require.Nil(t, pass.capture)
	require.Empty(t, pass.physicalEpoch)
	require.False(t, pass.sealed)
	require.False(t, pass.finished)
	require.Empty(t, p.preparedBestEffort)
	require.Zero(t, p.hunterManager.GetAll(source)[0].PacketsReceived)

	require.NoError(t, p.acceptBestEffortReplayBatch(freshCtx, freshIngress, pass, batch("accepted"), time.Now()))
	require.Equal(t, "accepted", pass.physicalEpoch)
	require.EqualValues(t, 1, pass.last)
	require.EqualValues(t, 1, p.hunterManager.GetAll(source)[0].PacketsReceived)
	require.NoError(t, pass.finishStream(freshCtx, p.replayAdmission(freshCtx, source, fresh)))
	require.True(t, pass.finished)
	require.Empty(t, p.preparedBestEffort)
}

type terminalReplayRelayStream struct {
	data.RelayDataService_StreamRelayPacketsServer
	ctx      context.Context
	messages []*data.RelayPacketMessage
	controls []*data.StreamControl
	readErr  error
}

func (s *terminalReplayRelayStream) Context() context.Context    { return s.ctx }
func (s *terminalReplayRelayStream) SetHeader(metadata.MD) error { return nil }
func (s *terminalReplayRelayStream) Send(control *data.StreamControl) error {
	s.controls = append(s.controls, control)
	return nil
}
func (s *terminalReplayRelayStream) Recv() (*data.RelayPacketMessage, error) {
	if len(s.messages) != 0 {
		message := s.messages[0]
		s.messages = s.messages[1:]
		return message, nil
	}
	if s.readErr != nil {
		return nil, s.readErr
	}
	return nil, io.EOF
}

func TestTerminalBestEffortReplayRelayPinsAcceptedPrefix(t *testing.T) {
	const origin, next, relay = "edge.example.test", "next.example.test", "relay.example.test"
	p, _ := prepareReplayIngress(t, origin)
	p.config.MaxHunters = 1
	p.config.RelayOrigins = map[string][]string{relay: {origin, next}}
	p.downstreamManager = downstream.NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { p.downstreamManager.Shutdown(time.Second) })
	peer := replayPeerContext(t.Context(), relay, "relay-leaf")
	leaf := lossPeerFingerprint(peer)
	register := func(token byte) (context.Context, *downstream.PacketStreamContract) {
		t.Helper()
		generation := bytes.Repeat([]byte{token}, streamregistration.GenerationSize)
		require.NoError(t, p.downstreamManager.Register(relay, "127.0.0.1:1", "", downstream.ForwardingContract{
			Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, PacketViewProfile: packetwire.OriginalPacketViewProfile,
			OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion, BestEffortReplayRelayVersion: packetwire.BestEffortReplayRelayVersion,
			PacketStreamGeneration: generation, LossReportPeerFingerprint: leaf,
		}))
		md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(peer, generation))
		ctx := metadata.NewIncomingContext(peer, md)
		contract, _, err := p.downstreamManager.PinPacketOpen(ctx, relay, leaf)
		require.NoError(t, err)
		return ctx, contract
	}
	ctx, relayContract := register(1)
	open := &data.BestEffortReplayRelayOpen{
		Origin: origin, ProducerSessionId: "run", CaptureEpoch: "pass", OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		FragmentOriginalsVersion: packetwire.FragmentOriginalsVersion,
	}
	run := func(stream *terminalReplayRelayStream, open *data.BestEffortReplayRelayOpen, contract *downstream.PacketStreamContract) error {
		return p.streamRelayedBestEffortReplay(stream, open, contract, relay, packetwire.FullLinkTypeBits, packetwire.FullLinkTypeBits)
	}
	batch := &data.PacketBatch{
		HunterId: origin, ProducerSessionId: open.ProducerSessionId, CaptureEpoch: open.CaptureEpoch, Sequence: 1,
		Packets: []*data.CapturedPacket{preparedCallPacket(t, "physical-prefix", 0, 0, 0)},
	}
	fileOnly := proto.CloneOf(open)
	fileOnly.CaptureEpoch, fileOnly.FragmentOriginalsVersion = "file-only", 0
	liBatch := proto.CloneOf(batch)
	liBatch.CaptureEpoch = fileOnly.CaptureEpoch
	var err error
	liBatch.SignedCapturePolicy, err = proto.Marshal(&management.SignedPolicySnapshot{Snapshot: &management.PolicySnapshot{OwnerKind: "li"}})
	require.NoError(t, err)
	liStream := &terminalReplayRelayStream{ctx: ctx, messages: []*data.RelayPacketMessage{{RelayId: relay, ProtocolVersion: 1, Batch: liBatch}}}
	require.Equal(t, codes.PermissionDenied, status.Code(run(liStream, fileOnly, relayContract)))
	require.Len(t, liStream.controls, 1, "relaying file-only data must not acquire LI authority")
	require.Zero(t, p.bestEffortReplay.passes[origin].last)

	stream := &terminalReplayRelayStream{ctx: ctx, readErr: status.Error(codes.Unavailable, "interrupted payload stream"), messages: []*data.RelayPacketMessage{{
		RelayId: relay, ProtocolVersion: 1, Batch: batch,
	}}}
	require.Equal(t, codes.Unavailable, status.Code(run(stream, open, relayContract)))
	require.Len(t, stream.controls, 2)
	require.Equal(t, packetwire.FragmentOriginalsVersion, stream.controls[0].FragmentOriginalsVersion)
	require.Zero(t, stream.controls[0].FragmentViewRecipeVersion)
	require.EqualValues(t, 1, stream.controls[1].AckSequence)
	pass := p.bestEffortReplay.passes[origin]
	require.EqualValues(t, 1, pass.last)
	require.False(t, pass.finished)
	require.NotNil(t, pass.capture)
	require.Zero(t, p.hunterManager.GetAll(origin)[0].PacketsReceived, "relay traffic cannot refresh a same-ID direct registration")

	directOpen, err := pass.identity.OpenBatch(origin)
	require.NoError(t, err)
	direct := &mockStreamPacketsServer{ctx: replayPeerContext(t.Context(), origin, "relay-leaf"), recvBatches: []*data.PacketBatch{directOpen}}
	require.Equal(t, codes.PermissionDenied, status.Code(p.StreamPackets(direct)), "a direct registration cannot claim a relayed pass even with the same leaf")
	require.Empty(t, direct.sentControls)

	changedOpen := &data.BestEffortReplayRelayOpen{
		Origin: origin, ProducerSessionId: open.ProducerSessionId, CaptureEpoch: open.CaptureEpoch,
		OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion, FragmentOriginalsVersion: packetwire.FragmentOriginalsVersion,
		FragmentViewRecipeVersion: packetwire.FragmentViewRecipeVersion,
	}
	changed := &terminalReplayRelayStream{ctx: ctx}
	require.Equal(t, codes.FailedPrecondition, status.Code(run(changed, changedOpen, relayContract)))
	require.Empty(t, changed.controls)

	// An authorized new origin cannot reclaim the detached pass while its exact
	// relay registration is still current, despite having no direct stream lease.
	nextOpen := &data.BestEffortReplayRelayOpen{
		Origin: next, ProducerSessionId: "run", CaptureEpoch: "next-pass", OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
	}
	nextStream := &terminalReplayRelayStream{ctx: ctx}
	require.Equal(t, codes.ResourceExhausted, status.Code(run(nextStream, nextOpen, relayContract)))
	require.Empty(t, nextStream.controls)

	same := &terminalReplayRelayStream{ctx: ctx}
	require.NoError(t, run(same, open, relayContract))
	require.True(t, pass.finished)
	require.True(t, pass.sealed)
	require.Nil(t, pass.capture)

	freshCtx, freshContract := register(2)
	fresh := &terminalReplayRelayStream{ctx: freshCtx}
	require.Equal(t, codes.FailedPrecondition, status.Code(run(fresh, open, freshContract)))
	require.Empty(t, fresh.controls)

	// Retirement of the relay registration frees its detached slot even though
	// the direct hunter registration for that origin is still present.
	nextStream = &terminalReplayRelayStream{ctx: freshCtx}
	require.NoError(t, run(nextStream, nextOpen, freshContract))
	require.NotContains(t, p.bestEffortReplay.passes, origin)
	require.Contains(t, p.bestEffortReplay.passes, next)
}

func TestTerminalOfflineTCPReplayRelayRequiresRegisteredProfile(t *testing.T) {
	const origin, relay = "edge.example.test", "relay.example.test"
	p, _ := prepareReplayIngress(t, origin)
	p.config.RelayOrigins = map[string][]string{relay: {origin}}
	p.downstreamManager = downstream.NewManager(true, "", "", "", false, "")
	t.Cleanup(func() { p.downstreamManager.Shutdown(time.Second) })
	peer := replayPeerContext(t.Context(), relay, "relay-leaf")
	register := func(token byte, tcp uint32) context.Context {
		t.Helper()
		generation := bytes.Repeat([]byte{token}, streamregistration.GenerationSize)
		require.NoError(t, p.downstreamManager.Register(relay, "127.0.0.1:1", "", downstream.ForwardingContract{
			Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, PacketViewProfile: packetwire.OriginalPacketViewProfile,
			OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion, BestEffortReplayRelayVersion: packetwire.BestEffortReplayRelayVersion,
			OfflineTCPOriginalsVersion: tcp, PacketStreamGeneration: generation, LossReportPeerFingerprint: lossPeerFingerprint(peer),
		}))
		md, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(peer, generation))
		return metadata.NewIncomingContext(peer, md)
	}
	open := &data.BestEffortReplayRelayOpen{
		Origin: origin, ProducerSessionId: "run", CaptureEpoch: "pass", OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		OfflineTcpOriginalsVersion: packetwire.OfflineTCPOriginalsVersion,
	}
	run := func(ctx context.Context, open *data.BestEffortReplayRelayOpen, readErr error) (*terminalReplayRelayStream, error) {
		t.Helper()
		stream := &terminalReplayRelayStream{ctx: ctx, readErr: readErr, messages: []*data.RelayPacketMessage{{
			RelayId: relay, ProtocolVersion: 1, RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile,
			BestEffortReplayOpen: open,
		}}}
		return stream, p.StreamRelayPackets(stream)
	}
	stream, err := run(register(1, 0), open, nil)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Empty(t, stream.controls)
	require.Empty(t, p.bestEffortReplay.passes)

	ctx := register(2, packetwire.OfflineTCPOriginalsVersion)
	denied := proto.CloneOf(open)
	denied.Origin = "undelegated.example.test"
	stream, err = run(ctx, denied, nil)
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	require.Empty(t, stream.controls)
	require.Empty(t, p.bestEffortReplay.passes)

	stream, err = run(ctx, open, status.Error(codes.Unavailable, "interrupted"))
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Len(t, stream.controls, 1)
	require.Equal(t, packetwire.OfflineTCPOriginalsVersion, stream.controls[0].OfflineTcpOriginalsVersion)
	require.Zero(t, stream.controls[0].AckSequence)
	require.False(t, p.bestEffortReplay.passes[origin].finished)

	plain := proto.CloneOf(open)
	plain.OfflineTcpOriginalsVersion = 0
	stream, err = run(ctx, plain, nil)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Empty(t, stream.controls)
	stream, err = run(ctx, open, nil)
	require.NoError(t, err)
	require.Len(t, stream.controls, 1)
	require.True(t, p.bestEffortReplay.passes[origin].finished)

	plain.CaptureEpoch = "ordinary-pass"
	stream, err = run(ctx, plain, nil)
	require.NoError(t, err)
	require.Len(t, stream.controls, 1)
	require.Zero(t, stream.controls[0].OfflineTcpOriginalsVersion)
}
