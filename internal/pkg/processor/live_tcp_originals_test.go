//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	pcapwriter "github.com/endorses/lippycat/internal/pkg/processor/pcap"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func liveTCPOriginalsRequest(hunterID string) *management.HunterRegistration {
	return &management.HunterRegistration{
		HunterId: hunterID, PacketStreamRegistrationVersion: streamregistration.Version,
		RawLinkTypeBits: packetwire.FullLinkTypeBits, PacketViewProfile: packetwire.OriginalPacketViewProfile,
		LiveTcpOriginalsVersion: packetwire.LiveTCPOriginalsVersion,
	}
}

func TestLiveTCPOriginalsRegistrationRequiresOrdinaryAuthenticatedTerminal(t *testing.T) {
	const hunterID = "edge.example.test"
	p, _ := prepareReplayIngress(t, hunterID)
	auth := replayPeerContext(t.Context(), hunterID, "live-tcp-leaf")
	offer := liveTCPOriginalsRequest(hunterID)
	for _, test := range []struct {
		name   string
		mutate func(*management.HunterRegistration)
	}{
		{"future version", func(offer *management.HunterRegistration) {
			offer.LiveTcpOriginalsVersion = packetwire.LiveTCPFragmentOriginalsVersion + 1
		}},
		{"unversioned", func(offer *management.HunterRegistration) { offer.PacketStreamRegistrationVersion = 0 }},
		{"legacy view", func(offer *management.HunterRegistration) { offer.PacketViewProfile = 0 }},
		{"file provenance", func(offer *management.HunterRegistration) { offer.OfflineProvenanceVersion = 1 }},
		{"live IP fragments", func(offer *management.HunterRegistration) { offer.LiveFragmentOriginalsVersion = 1 }},
		{"file IP fragments", func(offer *management.HunterRegistration) {
			offer.OfflineProvenanceVersion, offer.FragmentOriginalsVersion = 1, 1
		}},
		{"file TCP", func(offer *management.HunterRegistration) {
			offer.OfflineProvenanceVersion, offer.OfflineTcpOriginalsVersion = 1, 1
		}},
		{"events", func(offer *management.HunterRegistration) {
			offer.EventForwarding = sshNegotiationCaps(true, true, false)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := proto.CloneOf(offer)
			test.mutate(invalid)
			_, err := p.RegisterHunter(auth, invalid)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
		})
	}
	_, err := p.RegisterHunter(t.Context(), offer)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	other := replayPeerContext(t.Context(), "other.example.test", "different-leaf")
	_, err = p.RegisterHunter(other, offer)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	for _, test := range []struct {
		name string
		set  func(bool)
	}{
		{"LI", func(on bool) { p.config.LIEnabled = on }},
		{"LI handover", func(on bool) { p.config.LIHandover.Enabled = on }},
		{"upstream", func(on bool) {
			if on {
				p.upstreamManager = &upstream.Manager{}
			} else {
				p.upstreamManager = nil
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.set(true)
			defer test.set(false)
			_, err := p.RegisterHunter(auth, offer)
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
		})
	}
	response, err := p.RegisterHunter(auth, offer)
	require.NoError(t, err)
	require.Equal(t, packetwire.LiveTCPOriginalsVersion, response.LiveTcpOriginalsVersion)
	require.Len(t, response.PacketStreamGeneration, streamregistration.GenerationSize)

	header, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(auth, response.PacketStreamGeneration))
	reliable := &liveTCPReliableOpen{
		ctx: metadata.NewIncomingContext(auth, header),
		open: &data.ReliablePacketMessage{
			ProtocolVersion: packetreceipt.ProtocolVersion,
			Identity: &data.RawPacketIdentity{
				SourceId: hunterID, ProducerSessionId: "sender", CaptureEpoch: "run", DestinationId: "central", AckScope: "receiver",
			},
		},
	}
	err = p.StreamReliablePackets(reliable)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.ErrorContains(t, err, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
}

type liveTCPReliableOpen struct {
	data.ReliablePacketService_StreamReliablePacketsServer
	ctx  context.Context
	open *data.ReliablePacketMessage
}

func (s *liveTCPReliableOpen) Context() context.Context { return s.ctx }
func (s *liveTCPReliableOpen) Recv() (*data.ReliablePacketMessage, error) {
	return s.open, nil
}

func TestLiveFragmentedTCPRegistrationRejectsIncompatibleContracts(t *testing.T) {
	const hunterID = "edge.example.test"
	p, _ := prepareReplayIngress(t, hunterID)
	auth := replayPeerContext(t.Context(), hunterID, "direct-live-tcp-leaf")
	offer := liveTCPOriginalsRequest(hunterID)
	offer.LiveTcpOriginalsVersion = packetwire.LiveTCPFragmentOriginalsVersion
	_, err := p.RegisterHunter(t.Context(), offer)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	reliableOffer := proto.CloneOf(offer)
	reliableOffer.ReliableLiveTcpCapture = true
	_, err = p.RegisterHunter(auth, reliableOffer)
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "reliable capture needs a custody route")
	for _, test := range []struct {
		name   string
		mutate func(*management.HunterRegistration)
	}{
		{"live fragments", func(req *management.HunterRegistration) {
			req.LiveFragmentOriginalsVersion = packetwire.LiveFragmentOriginalsVersion
		}},
		{"file provenance", func(req *management.HunterRegistration) {
			req.OfflineProvenanceVersion = packetwire.OfflineProvenanceVersion
		}},
		{"reliable file provenance", func(req *management.HunterRegistration) {
			req.ReliableLiveTcpCapture = true
			req.OfflineProvenanceVersion = packetwire.OfflineProvenanceVersion
		}},
		{"legacy view", func(req *management.HunterRegistration) { req.PacketViewProfile = 0 }},
		{"unversioned stream", func(req *management.HunterRegistration) { req.PacketStreamRegistrationVersion = 0 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := proto.CloneOf(offer)
			test.mutate(invalid)
			_, err := p.RegisterHunter(auth, invalid)
			require.Equal(t, codes.InvalidArgument, status.Code(err))
		})
	}
	p.config.LIHandover.Enabled = true
	_, err = p.RegisterHunter(auth, offer)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	p.config.LIHandover.Enabled = false
	p.upstreamManager = &upstream.Manager{}
	_, err = p.RegisterHunter(auth, offer)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	p.upstreamManager = nil
	response, err := p.RegisterHunter(auth, offer)
	require.NoError(t, err)
	require.Equal(t, packetwire.LiveTCPFragmentOriginalsVersion, response.LiveTcpOriginalsVersion)
	require.Len(t, response.PacketStreamGeneration, streamregistration.GenerationSize)

	header, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(auth, response.PacketStreamGeneration))
	reliable := &liveTCPReliableOpen{
		ctx: metadata.NewIncomingContext(auth, header),
		open: &data.ReliablePacketMessage{
			ProtocolVersion: packetreceipt.ProtocolVersion, LiveTcpOriginalsVersion: packetwire.LiveTCPFragmentOriginalsVersion,
			Identity: &data.RawPacketIdentity{
				SourceId: hunterID, ProducerSessionId: "sender", CaptureEpoch: "run", DestinationId: "central", AckScope: "receiver",
			},
		},
	}
	err = p.StreamReliablePackets(reliable)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.ErrorContains(t, err, packetwire.ErrLiveTCPOriginalsUnsupported.Error())
}

func TestDirectLiveTCPOriginalsPinsExactVersionBeforeReceipt(t *testing.T) {
	const hunterID = "edge.example.test"
	p, _ := prepareReplayIngress(t, hunterID)
	auth := replayPeerContext(t.Context(), hunterID, "direct-live-tcp-leaf")
	register := func(version uint32) (context.Context, metadata.MD) {
		t.Helper()
		offer := liveTCPOriginalsRequest(hunterID)
		offer.LiveTcpOriginalsVersion = version
		response, err := p.RegisterHunter(auth, offer)
		require.NoError(t, err)
		require.Equal(t, version, response.LiveTcpOriginalsVersion)
		header, _ := metadata.FromOutgoingContext(streamregistration.Packet.WithGeneration(auth, response.PacketStreamGeneration))
		return metadata.NewIncomingContext(auth, header), header
	}
	noReceipt := func() {
		t.Helper()
		require.Zero(t, p.hunterManager.GetAll(hunterID)[0].PacketsReceived)
		require.Zero(t, p.packetWorkSnapshot().GetProcessedPacketProducts())
		require.Empty(t, p.packetBatchReports().GetReports())
	}
	probe := &data.PacketBatch{HunterId: hunterID}
	legacy := liveTCPOriginalsFixture(t, hunterID)
	direct := proto.CloneOf(legacy)
	direct.Packets[0].LiveTcpOriginals.Version = packetwire.LiveTCPFragmentOriginalsVersion
	ctx, header := register(packetwire.LiveTCPFragmentOriginalsVersion)
	foreign := replayPeerContext(t.Context(), hunterID, "replacement-live-tcp-leaf")
	learned := &data.PacketBatch{HunterId: hunterID, LearnedEvidenceVersions: []uint32{1}}
	for _, test := range []struct {
		name string
		ctx  context.Context
		open *data.PacketBatch
		code codes.Code
	}{
		{"different peer leaf", metadata.NewIncomingContext(foreign, header), probe, codes.PermissionDenied},
		{"payload before readiness", ctx, direct, codes.InvalidArgument},
		{"learned evidence offer", ctx, learned, codes.FailedPrecondition},
	} {
		t.Run(test.name, func(t *testing.T) {
			stream := &mockStreamPacketsServer{ctx: test.ctx, recvBatches: []*data.PacketBatch{test.open}}
			require.Equal(t, test.code, status.Code(p.StreamPackets(stream)))
			require.Empty(t, stream.sentControls)
			noReceipt()
		})
	}
	learnedData := proto.CloneOf(direct)
	learnedData.LearnedEvidenceVersions = []uint32{1}
	signedSelection := proto.CloneOf(direct)
	signedSelection.Packets[0].CaptureSelectionProof = []byte{1}
	for _, test := range []struct {
		name    string
		version uint32
		payload *data.PacketBatch
		code    codes.Code
	}{
		{"legacy payload under direct profile", packetwire.LiveTCPFragmentOriginalsVersion, legacy, codes.InvalidArgument},
		{"direct payload under legacy profile", packetwire.LiveTCPOriginalsVersion, direct, codes.InvalidArgument},
		{"learned evidence in direct data", packetwire.LiveTCPFragmentOriginalsVersion, learnedData, codes.FailedPrecondition},
		{"signed selection in direct data", packetwire.LiveTCPFragmentOriginalsVersion, signedSelection, codes.FailedPrecondition},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, _ := register(test.version)
			stream := &mockStreamPacketsServer{ctx: ctx, recvBatches: []*data.PacketBatch{probe, test.payload}}
			require.Equal(t, test.code, status.Code(p.StreamPackets(stream)))
			require.Len(t, stream.sentControls, 1)
			require.Equal(t, test.version, stream.sentControls[0].LiveTcpOriginalsVersion)
			require.Zero(t, stream.sentControls[0].AckSequence)
			noReceipt()
		})
	}

	ctx, _ = register(packetwire.LiveTCPFragmentOriginalsVersion)
	stream := &mockStreamPacketsServer{ctx: ctx, recvBatches: []*data.PacketBatch{probe, direct}}
	require.ErrorIs(t, p.StreamPackets(stream), io.EOF)
	require.Len(t, stream.sentControls, 2)
	require.Equal(t, packetwire.LiveTCPFragmentOriginalsVersion, stream.sentControls[0].LiveTcpOriginalsVersion)
	require.Equal(t, direct.Sequence, stream.sentControls[1].AckSequence)
	require.EqualValues(t, 1, p.hunterManager.GetAll(hunterID)[0].PacketsReceived)
	require.EqualValues(t, 1, p.packetWorkSnapshot().GetProcessedPacketProducts())
	require.Len(t, p.packetBatchReports().GetReports(), 1)
}

func TestLiveTCPOriginalsLogicalProjectionPreservesPhysicalOutput(t *testing.T) {
	const hunterID = "live-edge"
	wire := liveTCPOriginalsFixture(t, hunterID)
	p := &Processor{}
	for _, mutate := range []func(*data.PacketBatch){
		func(b *data.PacketBatch) { b.Sequence = 0 },
		func(b *data.PacketBatch) {
			b.MonitorEventAnalysis = data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_CLIENT_REQUIRED
		},
	} {
		invalid := proto.CloneOf(wire)
		mutate(invalid)
		_, err := p.decodeLiveTCPIngress(invalid, packetwire.LiveTCPOriginalsVersion)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
	}
	batch, err := p.decodeLiveTCPIngress(wire, packetwire.LiveTCPOriginalsVersion)
	require.NoError(t, err)
	require.True(t, batch.HasLiveTransportTCPOriginals())
	require.False(t, batch.HistoricalReplay)
	require.Len(t, batch.Envelopes, 1)
	scope := batch.Envelopes[0].Source.ObservationScope
	require.Equal(t, hunterID, scope.NodeID())
	require.Equal(t, "native", scope.CaptureEpoch())
	require.Equal(t, "transport", batch.Envelopes[0].Source.CaptureEpoch)
	require.Equal(t, "port0", scope.InterfaceName())
	handle, known := scope.LiveHandleIndex()
	require.True(t, known)
	require.Zero(t, handle)
	_, err = batch.ToProtoBatchE()
	require.ErrorIs(t, err, packetwire.ErrLiveTCPOriginalsUnsupported)
	logical, err := batch.ToProcessingProtoBatchE()
	require.NoError(t, err)
	require.Equal(t, wire.Packets[0].Data, logical.Packets[0].Data)
	require.Nil(t, logical.Packets[0].LiveTcpOriginals)
	require.Empty(t, wire.Packets[0].Metadata.SrcIp, "the hunter publishes SIP annotations without a transport tuple")
	meta := logical.Packets[0].Metadata
	require.Equal(t, "192.0.2.1", meta.SrcIp)
	require.Equal(t, "192.0.2.2", meta.DstIp)
	require.EqualValues(t, 5060, meta.SrcPort)
	require.EqualValues(t, 5060, meta.DstPort)
	require.Equal(t, "TCP", meta.Transport)
	originals := nativePCAPOriginals(batch, 0)
	require.Equal(t, 2, originals.Len())
	for i, record := range wire.Packets[0].LiveTcpOriginals.Records {
		frame, link, _, known := originals.CapturedRecord(i)
		require.True(t, known)
		require.Equal(t, layers.LinkTypeEthernet, link)
		require.Equal(t, record.Data, frame)
	}
}

func TestLiveTCPOriginalsEventAnalysisKeepsCheckedPhysicalScope(t *testing.T) {
	p := duplicateTestProcessor(t, false)
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindConn))
	require.NoError(t, p.eventDispatcher.Start(t.Context()))
	t.Cleanup(func() {
		p.eventRuntime.Close()
		require.NoError(t, p.eventDispatcher.Close(context.Background()))
	})
	wire := liveTCPOriginalsFixture(t, "scope-edge")
	for handle := range uint32(2) {
		wire.Sequence = uint64(handle) + 1
		wire.Packets[0].LiveTcpOriginals.HandleIndex = handle
		batch, err := p.decodeLiveTCPIngress(wire, packetwire.LiveTCPOriginalsVersion)
		require.NoError(t, err)
		logical, err := batch.ToProcessingProtoBatchE()
		require.NoError(t, err)
		p.emitConsumerProtocolEvents(batch, logical.Packets)
	}
	p.eventRuntime.Close()
	require.NoError(t, p.eventDispatcher.Flush(t.Context()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	require.Len(t, sink.events, 2)
	seen := make(map[uint32]string)
	for _, event := range sink.events {
		conn, ok := event.(events.ConnEvent)
		require.True(t, ok)
		assertLiveTCPConnectionCounts(t, conn, wire.Packets[0])
		envelope := conn.Envelope()
		scope := envelope.Provenance.ObservationScope
		require.Equal(t, "native", scope.CaptureEpoch())
		handle, known := scope.LiveHandleIndex()
		require.True(t, known)
		seen[handle] = envelope.UID
	}
	require.NotEmpty(t, seen[0])
	require.NotEmpty(t, seen[1])
	require.NotEqual(t, seen[0], seen[1])
}

func TestLiveTCPOriginalsMutualTLSWritesPhysicalRecordsAndMonitorsLogicalPacket(t *testing.T) {
	testLiveTCPOriginalsMutualTLS(t, liveTCPOriginalsFixture, packetwire.LiveTCPOriginalsVersion)
}

func TestLiveFragmentedTCPOriginalsMutualTLSCountsPhysicalRecords(t *testing.T) {
	for _, family := range []struct {
		name string
		ipv6 bool
	}{{"IPv4", false}, {"IPv6", true}} {
		t.Run(family.name, func(t *testing.T) {
			testLiveTCPOriginalsMutualTLS(t, func(t *testing.T, hunterID string) *data.PacketBatch {
				return liveFragmentedTCPOriginalsFixture(t, hunterID, family.ipv6)
			}, packetwire.LiveTCPFragmentOriginalsVersion)
		})
	}
}

func TestLiveFragmentedTCPOriginalsRetainAmbiguousAtOneDedupBoundary(t *testing.T) {
	p := duplicateTestProcessor(t, true)
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindConn))
	require.NoError(t, p.eventDispatcher.Start(t.Context()))
	t.Cleanup(func() {
		p.eventRuntime.Close()
		require.NoError(t, p.eventDispatcher.Close(context.Background()))
	})

	wire := liveFragmentedTCPOriginalsFixture(t, "edge", false)
	wire.Packets[0].InterfaceName = "mirror"
	for _, hunter := range []string{"edge", "mirror-edge"} {
		input := proto.CloneOf(wire)
		input.HunterId = hunter
		batch, err := p.decodeLiveTCPIngress(input, packetwire.LiveTCPFragmentOriginalsVersion)
		require.NoError(t, err)
		batch.MediaSourceTrusted = true
		logical, err := batch.ToProcessingProtoBatchE()
		require.NoError(t, err)
		p.emitConsumerProtocolEvents(batch, logical.Packets)
	}
	dedup := p.packetDuplicates.Stats()
	require.EqualValues(t, 2, dedup.Attempts)
	require.EqualValues(t, 2, dedup.Ambiguous)
	require.Zero(t, dedup.Claims)
	require.Zero(t, dedup.Duplicates)

	p.eventRuntime.Close()
	require.NoError(t, p.eventDispatcher.Flush(t.Context()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	require.Len(t, sink.events, 2)
	for _, observation := range sink.events {
		assertLiveTCPConnectionCounts(t, observation.(events.ConnEvent), wire.Packets[0])
	}
	require.NotEqual(t, sink.events[0].Envelope().UID, sink.events[1].Envelope().UID)
}

func testLiveTCPOriginalsMutualTLS(t *testing.T, fixture func(*testing.T, string) *data.PacketBatch, version uint32) {
	t.Helper()
	const hunterID = "live-edge"
	dir := t.TempDir()
	path := filepath.Join(dir, "unified.pcap")
	callDir := filepath.Join(dir, "calls")
	callPCAP := DefaultPcapWriterConfig()
	callPCAP.Enabled, callPCAP.OutputDir, callPCAP.FilePattern = true, callDir, "{callid}.pcap"
	p, err := newTestProcessor(t, Config{
		ProcessorID: "central", ListenAddr: "127.0.0.1:0", WriteFile: path, MaxSubscribers: 1,
		PcapWriterConfig: callPCAP,
	})
	require.NoError(t, err)
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindConn))
	require.NoError(t, p.eventDispatcher.Start(t.Context()))
	p.pcapWriter, err = pcapwriter.NewWriter(path)
	require.NoError(t, err)
	p.pcapWriter.Start(t.Context())
	pki := newRelayTestPKI(t)
	central, _, _ := pki.identity(t, "central")
	address := serveRelayTestProcessor(t, p, central, pki.pool)
	connect := func() *grpc.ClientConn {
		t.Helper()
		pair, _, _ := pki.identity(t, hunterID)
		conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool,
		})))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close()) })
		return conn
	}
	conn := connect()
	mgr, client := management.NewManagementServiceClient(conn), data.NewDataServiceClient(conn)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	wire := fixture(t, hunterID)
	open := func(client data.DataServiceClient, registration *management.RegistrationResponse, probe *data.PacketBatch) data.DataService_StreamPacketsClient {
		t.Helper()
		streamCtx := streamregistration.Packet.WithGeneration(ctx, registration.PacketStreamGeneration)
		stream, err := client.StreamPackets(streamCtx)
		require.NoError(t, err)
		require.NoError(t, stream.Send(probe))
		return stream
	}
	probe := &data.PacketBatch{HunterId: hunterID}
	legacyOffer := liveTCPOriginalsRequest(hunterID)
	legacyOffer.LiveTcpOriginalsVersion = 0
	legacy, err := mgr.RegisterHunter(ctx, legacyOffer)
	require.NoError(t, err)
	stream := open(client, legacy, probe)
	ready, err := stream.Recv()
	require.NoError(t, err)
	require.Zero(t, ready.LiveTcpOriginalsVersion)
	require.NoError(t, stream.Send(wire))
	_, err = stream.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Zero(t, p.hunterManager.GetAll(hunterID)[0].PacketsReceived)

	offer := liveTCPOriginalsRequest(hunterID)
	offer.LiveTcpOriginalsVersion = version
	registration, err := mgr.RegisterHunter(ctx, offer)
	require.NoError(t, err)
	require.Equal(t, version, registration.LiveTcpOriginalsVersion)
	foreign := open(data.NewDataServiceClient(connect()), registration, probe)
	_, err = foreign.Recv()
	require.Equal(t, codes.PermissionDenied, status.Code(err))
	learnedProbe := &data.PacketBatch{HunterId: hunterID, LearnedEvidenceVersions: []uint32{1}}
	_, err = open(client, registration, learnedProbe).Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	_, err = open(client, registration, wire).Recv()
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	fileOpen, err := (packetwire.BestEffortReplayIdentity{ProducerSessionID: "sender", CaptureEpoch: "file"}).OpenBatch(hunterID)
	require.NoError(t, err)
	_, err = open(client, registration, fileOpen).Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err))

	admit := func() data.DataService_StreamPacketsClient {
		t.Helper()
		stream := open(client, registration, probe)
		ready, err := stream.Recv()
		require.NoError(t, err)
		require.Zero(t, ready.AckSequence)
		require.Equal(t, version, ready.LiveTcpOriginalsVersion)
		require.Zero(t, ready.OfflineProvenanceVersion)
		require.Empty(t, ready.LearnedEvidenceVersions)
		return stream
	}
	stale := admit()
	registration, err = mgr.RegisterHunter(ctx, offer)
	require.NoError(t, err)
	_, err = stale.Recv()
	require.Equal(t, codes.Aborted, status.Code(err))

	bad := proto.CloneOf(wire)
	record := bad.Packets[0].LiveTcpOriginals.Records[0]
	if version == packetwire.LiveTCPFragmentOriginalsVersion {
		record.FragmentCompletionOrdinal = proto.Uint64(record.PhysicalOrdinal)
	} else {
		record.Data[len(record.Data)-1] ^= 0xff
	}
	stream = admit()
	require.NoError(t, stream.Send(bad))
	_, err = stream.Recv()
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Zero(t, p.hunterManager.GetAll(hunterID)[0].PacketsReceived)
	require.Zero(t, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())

	subscriber, err := client.SubscribePackets(ctx, &data.SubscribeRequest{ClientId: "ordinary-monitor", PacketViewProfile: packetwire.OriginalPacketViewProfile})
	require.NoError(t, err)
	require.Eventually(t, func() bool { return p.subscriberManager.Count() == 1 }, time.Second, time.Millisecond)
	stream = admit()
	require.NoError(t, stream.Send(wire))
	ack, err := stream.Recv()
	require.NoError(t, err)
	require.Equal(t, wire.Sequence, ack.AckSequence)
	require.Zero(t, ack.LiveTcpOriginalsVersion)
	require.EqualValues(t, 1, p.hunterManager.GetAll(hunterID)[0].PacketsReceived)
	require.EqualValues(t, 1, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
	observed, err := subscriber.Recv()
	require.NoError(t, err)
	require.Len(t, observed.Packets, 1)
	require.Equal(t, wire.Packets[0].Data, observed.Packets[0].Data)
	require.Equal(t, "live-tcp", observed.Packets[0].GetMetadata().GetSip().GetCallId())
	require.Nil(t, observed.Packets[0].LiveTcpOriginals)
	require.NoError(t, stream.CloseSend())
	_, err = stream.Recv()
	require.ErrorContains(t, err, io.EOF.Error())
	p.eventRuntime.Close()
	require.NoError(t, p.eventDispatcher.Flush(t.Context()))
	require.NoError(t, p.Shutdown())

	records := wire.Packets[0].LiveTcpOriginals.Records
	sink.mu.Lock()
	reported := append([]events.Event(nil), sink.events...)
	sink.mu.Unlock()
	require.Len(t, reported, 1)
	connection, ok := reported[0].(events.ConnEvent)
	require.True(t, ok)
	assertLiveTCPConnectionCounts(t, connection, wire.Packets[0])
	assertLiveTCPPCAP(t, path, records)
	files, err := filepath.Glob(filepath.Join(callDir, "*.pcap"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	assertLiveTCPPCAP(t, files[0], records)
}

func assertLiveTCPConnectionCounts(t *testing.T, conn events.ConnEvent, packet *data.CapturedPacket) {
	t.Helper()
	records := packet.LiveTcpOriginals.Records
	var ipBytes uint64
	var first, last time.Time
	for _, record := range records {
		original := gopacket.NewPacket(record.Data, layers.LinkTypeEthernet, gopacket.Default)
		switch ip := original.NetworkLayer().(type) {
		case *layers.IPv4:
			ipBytes += uint64(ip.Length)
		case *layers.IPv6:
			ipBytes += 40 + uint64(ip.Length)
		default:
			t.Fatalf("unexpected original network layer %T", ip)
		}
		stamp := time.Unix(record.Capture.Timestamp.Seconds, int64(record.Capture.Timestamp.Nanoseconds))
		if first.IsZero() || stamp.Before(first) {
			first = stamp
		}
		if stamp.After(last) {
			last = stamp
		}
	}
	logical := gopacket.NewPacket(packet.Data, layers.LinkTypeEthernet, gopacket.Default)
	envelope := conn.Envelope()
	require.Equal(t, events.CaptureScopeFiltered, envelope.CaptureScope)
	require.True(t, envelope.Partial)
	require.True(t, first.Equal(envelope.Timestamp))
	require.Equal(t, last.Sub(first), conn.Duration)
	require.EqualValues(t, len(records), conn.OriginPackets)
	require.Equal(t, ipBytes, conn.OriginIPBytes)
	require.EqualValues(t, len(logical.TransportLayer().LayerPayload()), conn.OriginBytes)
	require.Zero(t, conn.ResponsePackets)
}

const liveTCPFixtureMessage = "MESSAGE sip:local@example.test SIP/2.0\r\nCall-ID: live-tcp\r\nCSeq: 13 MESSAGE\r\nContent-Length: 0\r\n\r\n"

func liveFragmentedTCPOriginalsFixture(t *testing.T, hunterID string, ipv6 bool) *data.PacketBatch {
	t.Helper()
	wire := liveTCPOriginalsFixture(t, hunterID)
	packet := wire.Packets[0]
	const seq, split = 100, 30
	message := []byte(liveTCPFixtureMessage)
	packet.Data = eventfixture.TCPFragmentFixtureWholeFrame(t, ipv6, 40, seq, message)
	packet.CaptureLength, packet.OriginalLength = uint32(len(packet.Data)), uint32(len(packet.Data))
	fragments := eventfixture.TCPFragmentFrames(t, ipv6, 41, seq+split, message[split:])
	first := eventfixture.TCPFragmentFixtureWholeFrame(t, ipv6, 42, seq, message[:split])
	group := packet.LiveTcpOriginals
	group.Version = packetwire.LiveTCPFragmentOriginalsVersion
	group.CompletionOrdinal = 1
	group.Records = nil
	at := time.Unix(0, packet.TimestampNs)
	for i, frame := range [][]byte{fragments[1], fragments[0], first} {
		stamp := at.Add(time.Duration(1-i) * time.Nanosecond)
		record := &data.LiveTCPRecord{
			Data: frame, PhysicalOrdinal: uint64(i),
			Capture: &data.OfflineCaptureInfo{
				Timestamp:     &data.OfflineCaptureTime{Seconds: stamp.Unix(), Nanoseconds: uint32(stamp.Nanosecond())},
				CaptureLength: uint32(len(frame)), OriginalLength: uint32(len(frame)), InterfaceIndex: packet.InterfaceIndex,
			},
		}
		if i < 2 {
			record.FragmentCompletionOrdinal = proto.Uint64(group.CompletionOrdinal)
		}
		group.Records = append(group.Records, record)
	}
	return wire
}

func liveTCPOriginalsFixture(t *testing.T, hunterID string) *data.PacketBatch {
	t.Helper()
	const message = liveTCPFixtureMessage
	frame := func(seq uint32, payload string) []byte {
		link := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
		tcp := &layers.TCP{SrcPort: 5060, DstPort: 5060, Seq: seq, ACK: true, PSH: true, Window: 1024}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		buf := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, link, ip, tcp, gopacket.Payload(payload)))
		return buf.Bytes()
	}
	const split = 30
	at := time.Now().Truncate(time.Second).Add(173 * time.Nanosecond)
	physical := [][]byte{frame(10+split, message[split:]), frame(10, message[:split])}
	records := make([]*data.LiveTCPRecord, 0, len(physical))
	for index, bytes := range physical {
		stamp := at.Add(-time.Duration(index) * time.Nanosecond)
		records = append(records, &data.LiveTCPRecord{
			Data: bytes, PhysicalOrdinal: 5 + uint64(index), Capture: &data.OfflineCaptureInfo{
				Timestamp:     &data.OfflineCaptureTime{Seconds: stamp.Unix(), Nanoseconds: uint32(stamp.Nanosecond())},
				CaptureLength: uint32(len(bytes)), OriginalLength: uint32(len(bytes)), InterfaceIndex: 4,
			},
		})
	}
	logical := frame(1, message)
	return &data.PacketBatch{
		HunterId: hunterID, ProducerSessionId: "sender", CaptureEpoch: "transport", Sequence: 1,
		Packets: []*data.CapturedPacket{{
			Data: logical, TimestampNs: at.UnixNano(), LinkType: uint32(layers.LinkTypeEthernet),
			CaptureLength: uint32(len(logical)), OriginalLength: uint32(len(logical)), InterfaceIndex: 4, InterfaceName: "port0",
			Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "live-tcp", Method: "MESSAGE", CseqMethod: "MESSAGE", CseqNumber: 13}},
			LiveTcpOriginals: &data.LiveTCPOriginals{
				Version: packetwire.LiveTCPOriginalsVersion, CaptureEpoch: "native", HandleIndex: 0, PolicyGeneration: 7,
				OriginalLinkType: uint32(layers.LinkTypeEthernet), Records: records, CompletionOrdinal: 5,
			},
		}},
	}
}

func assertLiveTCPPCAP(t *testing.T, path string, records []*data.LiveTCPRecord) {
	t.Helper()
	file, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, reader.LinkType())
	for _, expected := range records {
		frame, metadata, err := reader.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, expected.Data, frame)
		require.EqualValues(t, expected.Capture.CaptureLength, metadata.CaptureLength)
		require.EqualValues(t, expected.Capture.OriginalLength, metadata.Length)
		timestamp := expected.Capture.Timestamp
		require.Equal(t, time.Unix(timestamp.Seconds, int64(timestamp.Nanoseconds)).UnixNano(), metadata.Timestamp.UnixNano())
	}
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}
