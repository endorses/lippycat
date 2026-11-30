//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/pkg/processor/flow"
	"github.com/endorses/lippycat/internal/pkg/processor/hunter"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

func newPacketReplayIngressProcessor() *Processor {
	const receiver = "replay-processor"
	p := &Processor{
		config:         Config{ProcessorID: receiver},
		hunterManager:  hunter.NewManager(receiver, 8, nil),
		filterManager:  filtering.NewManager("", nil, nil, nil, nil),
		flowController: flow.NewController(false),
	}
	p.packetWork = newPacketWorkCounters(&p.packetsReceived, &p.packetsForwarded)
	return p
}

func TestStreamPacketsRefusesBestEffortReplayBeforeReceipt(t *testing.T) {
	const source = "edge.example.test"
	for _, tc := range []struct {
		name     string
		modern   bool
		peerDNS  string
		incoming func(*testing.T, *data.PacketBatch) *data.PacketBatch
		code     codes.Code
	}{
		{
			name: "registered replay cannot advertise unavailable history ownership", modern: true, peerDNS: source,
			incoming: func(_ *testing.T, open *data.PacketBatch) *data.PacketBatch { return open }, code: codes.FailedPrecondition,
		},
		{
			name: "legacy registration never grants replay", peerDNS: source,
			incoming: func(_ *testing.T, open *data.PacketBatch) *data.PacketBatch { return open }, code: codes.FailedPrecondition,
		},
		{
			name: "unverified source identity", modern: true, peerDNS: "different.example.test",
			incoming: func(_ *testing.T, open *data.PacketBatch) *data.PacketBatch { return open }, code: codes.Unauthenticated,
		},
		{
			name: "partial replay identity", modern: true, peerDNS: source,
			incoming: func(_ *testing.T, open *data.PacketBatch) *data.PacketBatch {
				open.CaptureEpoch = ""
				return open
			}, code: codes.InvalidArgument,
		},
		{
			name: "payload on replay open", modern: true, peerDNS: source,
			incoming: func(t *testing.T, open *data.PacketBatch) *data.PacketBatch {
				open.Packets = []*data.CapturedPacket{preparedCallPacket(t, "preview", 0, 0, 0)}
				return open
			}, code: codes.InvalidArgument,
		},
		{
			name: "file data without a selected stream", modern: true, peerDNS: source,
			incoming: func(t *testing.T, open *data.PacketBatch) *data.PacketBatch {
				open.Sequence = 1
				open.Packets = []*data.CapturedPacket{preparedCallPacket(t, "unadmitted", 0, 0, 0)}
				return open
			}, code: codes.FailedPrecondition,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPacketReplayIngressProcessor()
			offer := &management.HunterRegistration{HunterId: source}
			if tc.modern {
				offer.PacketViewProfile = packetwire.OriginalPacketViewProfile
				offer.OfflineProvenanceVersion = packetwire.OfflineProvenanceVersion
			}
			reg, err := p.RegisterHunter(t.Context(), offer)
			require.NoError(t, err)
			require.Equal(t, offer.OfflineProvenanceVersion, reg.OfflineProvenanceVersion)
			// Exercise application trust checks with the verified TLS context
			// that gRPC would pass to the handler after transport authentication.
			ctx := replayPeerContext(t.Context(), tc.peerDNS, "identity")
			open := &data.PacketBatch{HunterId: source, ProducerSessionId: "run", CaptureEpoch: "pass"}
			stream := &mockStreamPacketsServer{ctx: ctx, recvBatches: []*data.PacketBatch{tc.incoming(t, open)}}
			require.Equal(t, tc.code, status.Code(p.StreamPackets(stream)))
			require.Empty(t, stream.sentControls)
			require.Zero(t, p.packetWorkSnapshot().GetProcessedPacketProducts())
			require.Empty(t, p.packetBatchReports().GetReports())
			require.Zero(t, p.hunterManager.GetAll(source)[0].PacketsReceived)
		})
	}
}

func replayPeerContext(ctx context.Context, source, certificateID string) context.Context {
	certificate := &x509.Certificate{DNSNames: []string{source}, Raw: []byte(certificateID)}
	return peer.NewContext(ctx, &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{certificate}, VerifiedChains: [][]*x509.Certificate{{certificate}},
	}}})
}

func prepareReplayIngress(t *testing.T, source string) (*Processor, func()) {
	t.Helper()
	p := bestEffortCaptureTestProcessor(t, 8, true)
	ingress := newPacketReplayIngressProcessor()
	p.config, p.hunterManager, p.filterManager, p.flowController = ingress.config, ingress.hunterManager, ingress.filterManager, ingress.flowController
	register := func() {
		t.Helper()
		result, err := p.RegisterHunter(t.Context(), &management.HunterRegistration{
			HunterId: source, PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		})
		require.NoError(t, err)
		require.True(t, result.Accepted)
	}
	register()
	return p, register
}

type replayAckLostStream struct{ *mockStreamPacketsServer }

func (s replayAckLostStream) Send(control *data.StreamControl) error {
	if control.AckSequence > 0 {
		return status.Error(codes.Unavailable, "lost packet acknowledgment")
	}
	return s.mockStreamPacketsServer.Send(control)
}

func TestBestEffortReplayStreamResumesHistoricalOwnerAndRejectsChangedEvidence(t *testing.T) {
	const source = "edge.example.test"
	p, register := prepareReplayIngress(t, source)
	id := packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "pass-1"}
	open, err := id.OpenBatch(source)
	require.NoError(t, err)
	dataBatch := func(sequence uint64, physical string) *data.PacketBatch {
		packet := preparedCallPacket(t, "historical", 0, 0, 0)
		packet.OfflineProvenance.CaptureEpoch = physical
		return &data.PacketBatch{HunterId: source, ProducerSessionId: id.ProducerSessionID, CaptureEpoch: id.CaptureEpoch, Sequence: sequence, Packets: []*data.CapturedPacket{packet}}
	}
	first := &mockStreamPacketsServer{ctx: replayPeerContext(t.Context(), source, "peer-1"), recvBatches: []*data.PacketBatch{open, dataBatch(1, "physical-1")}}
	require.Equal(t, codes.Unavailable, status.Code(p.StreamPackets(replayAckLostStream{first})))
	require.Len(t, first.sentControls, 1)
	require.Equal(t, packetwire.OfflineProvenanceVersion, first.sentControls[0].OfflineProvenanceVersion)
	pass := p.bestEffortReplay.passes[source]
	owner := pass.capture
	require.NotNil(t, owner)
	require.False(t, pass.sealed)
	require.False(t, pass.finished)
	require.EqualValues(t, 1, pass.last)
	require.EqualValues(t, 1, p.packetWorkSnapshot().GetProcessedPacketProducts())
	require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, p.packetBatchReports().GetReports()[0].GetReplay())

	register()
	replacement := func(peerID string, batches ...*data.PacketBatch) *mockStreamPacketsServer {
		return &mockStreamPacketsServer{ctx: replayPeerContext(t.Context(), source, peerID), recvBatches: append([]*data.PacketBatch{open}, batches...)}
	}
	foreignPeer := replacement("peer-2")
	require.Equal(t, codes.PermissionDenied, status.Code(p.StreamPackets(foreignPeer)))
	require.Empty(t, foreignPeer.sentControls)
	wrongEpoch := replacement("peer-1", dataBatch(2, "physical-2"))
	require.Equal(t, codes.FailedPrecondition, status.Code(p.StreamPackets(wrongEpoch)))
	duplicate := replacement("peer-1", dataBatch(1, "physical-1"))
	require.Equal(t, codes.FailedPrecondition, status.Code(p.StreamPackets(duplicate)))
	require.Zero(t, p.hunterManager.GetAll(source)[0].PacketsReceived)
	require.Same(t, owner, pass.capture)

	valid := replacement("peer-1", dataBatch(2, "physical-1"))
	require.NoError(t, p.StreamPackets(valid))
	require.Len(t, valid.sentControls, 2)
	require.EqualValues(t, 2, valid.sentControls[1].AckSequence)
	require.Zero(t, valid.sentControls[1].OfflineProvenanceVersion)
	require.EqualValues(t, 1, p.hunterManager.GetAll(source)[0].PacketsReceived)
	require.EqualValues(t, 2, p.packetWorkSnapshot().GetProcessedPacketProducts())
	require.Empty(t, p.preparedBestEffort)
	require.True(t, pass.finished)
	require.Nil(t, pass.capture)
	require.NoError(t, p.StreamPackets(replacement("peer-1")), "an empty reconnect can recover the terminal outcome")
	require.Equal(t, codes.FailedPrecondition, status.Code(p.StreamPackets(replacement("peer-1", dataBatch(3, "physical-1")))))
	second, err := (packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "pass-2"}).OpenBatch(source)
	require.NoError(t, err)
	require.NoError(t, p.StreamPackets(&mockStreamPacketsServer{ctx: replayPeerContext(t.Context(), source, "peer-1"), recvBatches: []*data.PacketBatch{second}}))
	require.Equal(t, codes.FailedPrecondition, status.Code(p.StreamPackets(replacement("peer-1"))))
}

type replayStreamContext struct {
	grpc.ServerStream
	ctx context.Context
}

func (s replayStreamContext) Context() context.Context { return s.ctx }

func TestBestEffortReplayHalfCloseJoinsHistoricalOutputBeforeRPCSuccess(t *testing.T) {
	const source = "edge.example.test"
	p, _ := prepareReplayIngress(t, source)
	var queued atomic.Int32
	queued.Store(10)
	p.flowController.SetPCAPQueue(func() int { return int(queued.Load()) }, func() int { return 10 })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer(grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		return handler(srv, replayStreamContext{ServerStream: stream, ctx: replayPeerContext(stream.Context(), source, "peer-1")})
	}))
	data.RegisterDataServiceServer(server, p)
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	defer func() { server.Stop(); require.NoError(t, <-served) }()
	conn, err := grpc.NewClient("passthrough:///file-replay", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return listener.DialContext(ctx)
	}))
	require.NoError(t, err)
	defer func() { require.NoError(t, conn.Close()) }()
	start, release := make(chan struct{}), make(chan struct{})
	permitFinish := sync.OnceFunc(func() { close(release) })
	defer permitFinish()
	p.callLifecycle.Subscribe(func(event CallFinalizationEvent) {
		if _, call, ok := splitScopedCallKey(event.CallID); ok && call == "file-eof" {
			close(start)
			<-release
		}
	})
	client, err := data.NewDataServiceClient(conn).StreamPackets(ctx)
	require.NoError(t, err)
	id := packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "pass"}
	open, err := id.OpenBatch(source)
	require.NoError(t, err)
	require.NoError(t, client.Send(open))
	ready, err := client.Recv()
	require.NoError(t, err)
	require.Equal(t, packetwire.OfflineProvenanceVersion, ready.OfflineProvenanceVersion)
	require.Equal(t, data.FlowControl_FLOW_PAUSE, ready.FlowControl)
	queued.Store(0)
	resume, err := client.Recv()
	require.NoError(t, err)
	require.Equal(t, data.FlowControl_FLOW_RESUME, resume.FlowControl)
	require.Zero(t, resume.AckSequence)
	require.Zero(t, resume.OfflineProvenanceVersion)
	batch := &data.PacketBatch{HunterId: source, ProducerSessionId: id.ProducerSessionID, CaptureEpoch: id.CaptureEpoch, Sequence: 1, Packets: []*data.CapturedPacket{preparedCallPacket(t, "file-eof", 0, 0, 0)}}
	require.NoError(t, client.Send(batch))
	ack, err := client.Recv()
	require.NoError(t, err)
	require.EqualValues(t, 1, ack.AckSequence)
	require.NoError(t, client.CloseSend())
	terminal := make(chan error, 1)
	go func() { _, err := client.Recv(); terminal <- err }()
	select {
	case <-start:
	case <-ctx.Done():
		t.Fatal("half-close did not begin file output finalization")
	}
	competing := &mockStreamPacketsServer{ctx: replayPeerContext(ctx, source, "peer-1"), recvBatches: []*data.PacketBatch{open}}
	require.Equal(t, codes.Aborted, status.Code(p.StreamPackets(competing)))
	require.Empty(t, competing.sentControls)
	select {
	case err := <-terminal:
		t.Fatalf("terminal response before accepted output joined: %v", err)
	default:
	}
	permitFinish()
	select {
	case err := <-terminal:
		require.ErrorIs(t, err, io.EOF)
	case <-ctx.Done():
		t.Fatal("file replay EOF was not acknowledged after output joined")
	}
}

func TestBestEffortReplayReclaimsDetachedOwnerAfterRegistrationRemoval(t *testing.T) {
	const source, next = "edge.example.test", "next.example.test"
	p, _ := prepareReplayIngress(t, source)
	p.config.MaxHunters = 1
	id := packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "pass"}
	first, err := id.OpenBatch(source)
	require.NoError(t, err)
	batch := &data.PacketBatch{HunterId: source, ProducerSessionId: id.ProducerSessionID, CaptureEpoch: id.CaptureEpoch, Sequence: 1, Packets: []*data.CapturedPacket{preparedCallPacket(t, "expired-owner", 0, 0, 0)}}
	stream := &mockStreamPacketsServer{ctx: replayPeerContext(t.Context(), source, "first-peer"), recvBatches: []*data.PacketBatch{first, batch}}
	require.Equal(t, codes.Unavailable, status.Code(p.StreamPackets(replayAckLostStream{stream})))
	pass := p.bestEffortReplay.passes[source]
	require.NotNil(t, pass.capture)
	require.False(t, pass.finished)
	registerNext := func() {
		result, err := p.RegisterHunter(t.Context(), &management.HunterRegistration{
			HunterId: next, PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
		})
		require.NoError(t, err)
		require.True(t, result.Accepted)
	}
	nextOpen, err := id.OpenBatch(next)
	require.NoError(t, err)
	nextStream := func() *mockStreamPacketsServer {
		return &mockStreamPacketsServer{ctx: replayPeerContext(t.Context(), next, "next-peer"), recvBatches: []*data.PacketBatch{nextOpen}}
	}
	registerNext()
	blocked := nextStream()
	require.Equal(t, codes.ResourceExhausted, status.Code(p.StreamPackets(blocked)))
	require.Empty(t, blocked.sentControls)
	require.GreaterOrEqual(t, p.hunterManager.MarkStale(-time.Second), 1)
	require.Contains(t, p.hunterManager.RemoveStale(-time.Second), source)
	registerNext()
	require.NoError(t, p.StreamPackets(nextStream()))
	require.True(t, pass.failed, "cleanup cannot confirm the old transport's EOF")
	require.Nil(t, pass.capture)
	require.Empty(t, p.preparedBestEffort)
	require.NotContains(t, p.bestEffortReplay.passes, source)
	require.Len(t, p.bestEffortReplay.passes, 1)
}

func TestStreamPacketsLiveProbeKeepsLegacyAcknowledgmentAndRejectsLateReplayOpen(t *testing.T) {
	const source = "edge.example.test"
	p := newPacketReplayIngressProcessor()
	reg, err := p.RegisterHunter(t.Context(), &management.HunterRegistration{
		HunterId: source, PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion,
	})
	require.NoError(t, err)
	require.Equal(t, packetwire.OfflineProvenanceVersion, reg.OfflineProvenanceVersion)
	probe := &data.PacketBatch{HunterId: source}
	live := &data.PacketBatch{HunterId: source, ProducerSessionId: "run", CaptureEpoch: "live", Sequence: 1}
	stream := &mockStreamPacketsServer{ctx: t.Context(), recvBatches: []*data.PacketBatch{probe, live}}
	require.ErrorIs(t, p.StreamPackets(stream), io.EOF)
	require.Len(t, stream.sentControls, 2)
	require.Zero(t, stream.sentControls[0].AckSequence)
	require.Zero(t, stream.sentControls[0].OfflineProvenanceVersion)
	require.Equal(t, packetwire.OriginalPacketViewProfile, stream.sentControls[0].PacketViewProfile)
	require.Equal(t, live.Sequence, stream.sentControls[1].AckSequence)
	require.Zero(t, stream.sentControls[1].PacketViewProfile)
	open := &data.PacketBatch{HunterId: source, ProducerSessionId: "run", CaptureEpoch: "replay"}
	stream = &mockStreamPacketsServer{ctx: t.Context(), recvBatches: []*data.PacketBatch{probe, open}}
	err = p.StreamPackets(stream)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.ErrorContains(t, err, "selected at packet stream open")
	require.Len(t, stream.sentControls, 1)
	require.Zero(t, stream.sentControls[0].OfflineProvenanceVersion)
}
