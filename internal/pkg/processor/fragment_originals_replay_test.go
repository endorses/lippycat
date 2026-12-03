//go:build processor || tap || all

package processor

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	pcapwriter "github.com/endorses/lippycat/internal/pkg/processor/pcap"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestFragmentOriginalsRegistrationAndPassIdentity(t *testing.T) {
	const edge = "edge.example.test"
	p, _ := prepareReplayIngress(t, edge)
	ctx := replayPeerContext(t.Context(), edge, "registered")
	req := &management.HunterRegistration{HunterId: edge, PacketViewProfile: 1, OfflineProvenanceVersion: 1, FragmentOriginalsVersion: 1}
	for _, tc := range []struct {
		ctx               context.Context
		view, file, group uint32
		code              codes.Code
	}{
		{t.Context(), 1, 1, 1, codes.Unauthenticated},
		{replayPeerContext(t.Context(), "other.example.test", "different"), 1, 1, 1, codes.Unauthenticated},
		{ctx, 0, 1, 1, codes.InvalidArgument}, {ctx, 1, 0, 1, codes.InvalidArgument}, {ctx, 1, 1, 2, codes.InvalidArgument},
	} {
		candidate := proto.Clone(req).(*management.HunterRegistration)
		candidate.PacketViewProfile, candidate.OfflineProvenanceVersion, candidate.FragmentOriginalsVersion = tc.view, tc.file, tc.group
		_, err := p.RegisterHunter(tc.ctx, candidate)
		require.Equal(t, tc.code, status.Code(err))
	}
	eventReq := proto.Clone(req).(*management.HunterRegistration)
	eventReq.EventForwarding = sshNegotiationCaps(true, true, false)
	_, eventErr := p.RegisterHunter(ctx, eventReq)
	require.Equal(t, codes.InvalidArgument, status.Code(eventErr))
	p.upstreamManager = &upstream.Manager{}
	_, err := p.RegisterHunter(ctx, req)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	reliable := proto.CloneOf(req)
	reliable.ReliableFragmentReplay = true
	_, err = p.RegisterHunter(ctx, reliable)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	reliable.PacketStreamRegistrationVersion, reliable.FragmentViewRecipeVersion = 1, 1
	reliableRegistration, err := p.RegisterHunter(ctx, reliable)
	require.NoError(t, err)
	require.EqualValues(t, 1, reliableRegistration.FragmentOriginalsVersion)
	require.Len(t, reliableRegistration.PacketStreamGeneration, 32)
	p.upstreamManager = nil
	reg, err := p.RegisterHunter(ctx, req)
	require.NoError(t, err)
	require.EqualValues(t, 1, reg.FragmentOriginalsVersion)
	open, err := (packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "pass"}).OpenBatch(edge)
	require.NoError(t, err)
	foreign := &mockStreamPacketsServer{ctx: replayPeerContext(t.Context(), edge, "other-cert-for-same-name"), recvBatches: []*data.PacketBatch{open}}
	require.Equal(t, codes.PermissionDenied, status.Code(p.StreamPackets(foreign)))
	require.Empty(t, foreign.sentControls)
	ordinary := &mockStreamPacketsServer{ctx: ctx, recvBatches: []*data.PacketBatch{{HunterId: edge}}}
	require.ErrorIs(t, p.StreamPackets(ordinary), io.EOF)
	require.Len(t, ordinary.sentControls, 1)
	require.Zero(t, ordinary.sentControls[0].FragmentOriginalsVersion)
	withSidecar := &data.PacketBatch{HunterId: edge, Sequence: 1, Packets: []*data.CapturedPacket{{OfflineFragmentOriginals: &data.OfflineFragmentOriginals{Version: 1}}}}
	ordinary = &mockStreamPacketsServer{ctx: ctx, recvBatches: []*data.PacketBatch{withSidecar}}
	require.Equal(t, codes.FailedPrecondition, status.Code(p.StreamPackets(ordinary)))
	require.Empty(t, ordinary.sentControls)
	ungrouped := &data.PacketBatch{HunterId: edge, Sequence: 1, ProducerSessionId: open.ProducerSessionId, CaptureEpoch: open.CaptureEpoch, Packets: []*data.CapturedPacket{preparedCallPacket(t, "ordinary-file-record", 0, 0, 0)}}
	finite := &mockStreamPacketsServer{ctx: ctx, recvBatches: []*data.PacketBatch{open, ungrouped}}
	require.NoError(t, p.StreamPackets(finite))
	require.EqualValues(t, 1, finite.sentControls[0].FragmentOriginalsVersion)
	req.FragmentOriginalsVersion = 0
	_, err = p.RegisterHunter(ctx, req)
	require.NoError(t, err)
	downgrade := &mockStreamPacketsServer{ctx: ctx, recvBatches: []*data.PacketBatch{open}}
	require.Equal(t, codes.FailedPrecondition, status.Code(p.StreamPackets(downgrade)))
	require.Empty(t, downgrade.sentControls)
}

func TestFragmentOriginalsMutualTLSReplayWritesVerifiedPhysicalRecords(t *testing.T) {
	t.Run("plain", func(t *testing.T) { testFragmentOriginalsMutualTLS(t, 0) })
	t.Run("VXLAN", func(t *testing.T) { testFragmentOriginalsMutualTLS(t, 1) })
}

func testFragmentOriginalsMutualTLS(t *testing.T, recipeVersion uint32) {
	t.Helper()
	const edge = "edge.example.test"
	out := filepath.Join(t.TempDir(), "received.pcap")
	p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", WriteFile: out, MaxSubscribers: 1})
	require.NoError(t, err)
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindConn))
	require.NoError(t, p.eventDispatcher.Start(t.Context()))
	t.Cleanup(func() { p.eventRuntime.Close(); require.NoError(t, p.eventDispatcher.Close(context.Background())) })
	p.pcapWriter, err = pcapwriter.NewWriter(out)
	require.NoError(t, err)
	p.pcapWriter.Start(t.Context())
	pki := newRelayTestPKI(t)
	pair, _, _ := pki.identity(t, "central")
	address := serveRelayTestProcessor(t, p, pair, pki.pool)
	pair, _, _ = pki.identity(t, edge)
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool})))
	require.NoError(t, err)
	defer func() { require.NoError(t, conn.Close()) }()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req := &management.HunterRegistration{HunterId: edge, PacketViewProfile: 1, OfflineProvenanceVersion: 1}
	mgmt := management.NewManagementServiceClient(conn)
	client := data.NewDataServiceClient(conn)
	open, err := (packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "pass"}).OpenBatch(edge)
	require.NoError(t, err)
	wire, records := fragmentReplayExample(t, open, recipeVersion)
	reg, err := mgmt.RegisterHunter(ctx, req)
	require.NoError(t, err)
	require.Zero(t, reg.FragmentOriginalsVersion)
	legacy, err := client.StreamPackets(ctx)
	require.NoError(t, err)
	oldOpen := proto.Clone(open).(*data.PacketBatch)
	oldOpen.CaptureEpoch = "legacy-pass"
	require.NoError(t, legacy.Send(oldOpen))
	ready, err := legacy.Recv()
	require.NoError(t, err)
	require.Zero(t, ready.FragmentOriginalsVersion)
	oldWire := proto.Clone(wire).(*data.PacketBatch)
	oldWire.CaptureEpoch = oldOpen.CaptureEpoch
	require.NoError(t, legacy.Send(oldWire))
	_, err = legacy.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Zero(t, p.hunterManager.GetAll(edge)[0].PacketsReceived)
	req.FragmentOriginalsVersion, req.FragmentViewRecipeVersion = 1, recipeVersion
	reg, err = mgmt.RegisterHunter(ctx, req)
	require.NoError(t, err)
	require.EqualValues(t, 1, reg.FragmentOriginalsVersion)
	require.Equal(t, recipeVersion, reg.FragmentViewRecipeVersion)
	subscriber, err := client.SubscribePackets(ctx, &data.SubscribeRequest{ClientId: "file-view-only", PacketViewProfile: 1, OfflineProvenanceVersion: 1})
	require.NoError(t, err)
	require.Eventually(t, func() bool { return p.subscriberManager.Count() == 1 }, time.Second, time.Millisecond)
	admit := func() data.DataService_StreamPacketsClient {
		t.Helper()
		rpc, err := client.StreamPackets(ctx)
		require.NoError(t, err)
		require.NoError(t, rpc.Send(open))
		ready, err := rpc.Recv()
		require.NoError(t, err)
		require.EqualValues(t, 1, ready.FragmentOriginalsVersion)
		require.Equal(t, recipeVersion, ready.FragmentViewRecipeVersion)
		return rpc
	}
	bad := proto.Clone(wire).(*data.PacketBatch)
	bad.Packets[0].OfflineFragmentOriginals.Records[0].Data[len(records[0])-1] ^= 0xff
	rpc := admit()
	require.NoError(t, rpc.Send(bad))
	_, err = rpc.Recv()
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Zero(t, p.hunterManager.GetAll(edge)[0].PacketsReceived)
	rpc = admit()
	require.NoError(t, rpc.Send(wire))
	ack, err := rpc.Recv()
	require.NoError(t, err)
	require.Equal(t, wire.Sequence, ack.AckSequence)
	require.Zero(t, ack.FragmentOriginalsVersion)
	require.Zero(t, ack.FragmentViewRecipeVersion)
	require.NoError(t, rpc.CloseSend())
	_, err = rpc.Recv()
	require.ErrorIs(t, err, io.EOF)
	require.EqualValues(t, 1, p.hunterManager.GetAll(edge)[0].PacketsReceived)
	require.EqualValues(t, 1, p.eventRuntime.Stats().Observed)
	require.NoError(t, p.eventDispatcher.Flush(t.Context()))
	sink.mu.Lock()
	captured := append([]events.Event(nil), sink.events...)
	sink.mu.Unlock()
	require.Len(t, captured, 1)
	row := captured[0].(events.ConnEvent)
	require.EqualValues(t, 2, row.OriginPackets)
	require.Equal(t, time.Second, row.Duration)
	if recipeVersion == 0 {
		require.EqualValues(t, 56, row.OriginIPBytes)
		require.EqualValues(t, 8, row.OriginBytes)
	} else {
		require.EqualValues(t, 218, row.OriginIPBytes)
		require.EqualValues(t, 64, row.OriginBytes)
	}
	_, err = subscriber.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "file-view-only monitor must refuse the group without downgrading it")
	f, err := os.Open(out)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	reader, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	if recipeVersion == 0 {
		require.Equal(t, layers.LinkTypeRaw, reader.LinkType())
	} else {
		require.Equal(t, layers.LinkTypeEthernet, reader.LinkType())
	}
	for i, original := range records {
		raw, ci, err := reader.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, original, raw)
		require.Equal(t, len(original)+i, ci.Length)
		require.Equal(t, time.Unix(100-int64(i), 37).UnixNano(), ci.Timestamp.UnixNano())
	}
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}

func fragmentReplayExample(t *testing.T, open *data.PacketBatch, recipeVersion uint32) (*data.PacketBatch, [][]byte) {
	t.Helper()
	var records [][]byte
	link := layers.LinkTypeRaw
	if recipeVersion != 0 {
		inner, err := eventfixture.NetworkDatagram("192.0.2.3", "192.0.2.4", 80, 81, bytes.Repeat([]byte{0x42}, 64), time.Unix(100, 0))
		require.NoError(t, err)
		vxlan := append([]byte{0x08, 0, 0, 0, 0, 0, 17, 0}, inner.Packet.Data()...)
		fragments := eventfixture.UDPFragmentFrames(t, true, 2, 4789, vxlan)
		link = layers.LinkTypeEthernet
		records = [][]byte{fragments[1], fragments[0]}
	} else {
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Id: 2, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}, FragOffset: 1}
		for _, part := range [][]byte{[]byte("payload!"), {0, 80, 0, 81, 0, 16, 0, 0}} {
			b := gopacket.NewSerializeBuffer()
			require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, gopacket.Payload(part)))
			records = append(records, b.Bytes())
			ip.Flags, ip.FragOffset = layers.IPv4MoreFragments, 0
		}
	}
	return fragmentReplayWire(t, open, recipeVersion, link, records), records
}

func fragmentReplayWire(t *testing.T, open *data.PacketBatch, recipeVersion uint32, link layers.LinkType, records [][]byte) *data.PacketBatch {
	t.Helper()
	path := filepath.Join(t.TempDir(), "capture.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(f)
	require.NoError(t, w.WriteFileHeader(65535, link))
	for i, raw := range records {
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100-int64(i), 37), CaptureLength: len(raw), Length: len(raw) + i}, raw))
	}
	require.NoError(t, f.Close())
	var envelopes []*pipeline.PacketEnvelope
	err = capture.RunOfflineSourceOrderStream(t.Context(), []string{path}, "", capture.CaptureOptions{SourceNodeID: open.HunterId, ReassembleIPFragments: true, RetainFragmentOriginals: true}, func(_ context.Context, in <-chan capture.PacketInfo) error {
		for info := range in {
			if info.Packet == nil {
				continue
			}
			envelope := captureadapter.FromPacketInfo(info, pipeline.SourcePCAPReplay)
			envelope.DirectMatchedFilterIDs, envelope.MatchedFilterIDs = []string{"direct"}, []string{"direct"}
			envelopes = append(envelopes, envelope)
		}
		return nil
	})
	require.NoError(t, err)
	require.Len(t, envelopes, 1)
	batch, err := grpcadapter.ToPacketBatchWithOfflineFragmentViews(&pipeline.PacketBatch{Source: pipeline.SourceProvenance{NodeID: open.HunterId, ProducerSessionID: open.ProducerSessionId, CaptureEpoch: open.CaptureEpoch}, Sequence: 1, Packets: envelopes}, recipeVersion)
	require.NoError(t, err)
	group := batch.Packets[0].OfflineFragmentOriginals
	require.NotNil(t, group)
	require.Equal(t, recipeVersion != 0, group.ReassembledView != nil)
	if recipeVersion != 0 {
		decoded, err := source.FromProtoBatchWithOfflineFragmentViewsE(batch, recipeVersion)
		require.NoError(t, err)
		scope := decoded.Envelopes[0].Source.ObservationScope
		require.EqualValues(t, 6, scope.IPVersion())
		path, known := scope.Encapsulation()
		require.True(t, known)
		require.Len(t, path, 1)
		src, dst, vni, ok := path[0].VXLAN()
		require.True(t, ok)
		require.EqualValues(t, 17, vni)
		require.Equal(t, "[2001:db8::1]:4789", src.String())
		require.Equal(t, "[2001:db8::2]:4789", dst.String())
	}
	return batch
}

func TestFragmentViewRecipeRequiresGroupAndPinsReplayPass(t *testing.T) {
	const edge = "edge.example.test"
	p, _ := prepareReplayIngress(t, edge)
	ctx := replayPeerContext(t.Context(), edge, "registered")
	req := &management.HunterRegistration{HunterId: edge, PacketViewProfile: 1, OfflineProvenanceVersion: 1, FragmentViewRecipeVersion: 1}
	_, err := p.RegisterHunter(ctx, req)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	req.FragmentOriginalsVersion, req.FragmentViewRecipeVersion = 1, 2
	_, err = p.RegisterHunter(ctx, req)
	require.Equal(t, codes.InvalidArgument, status.Code(err))

	open, err := (packetwire.BestEffortReplayIdentity{ProducerSessionID: "run", CaptureEpoch: "pass"}).OpenBatch(edge)
	require.NoError(t, err)
	req.FragmentViewRecipeVersion = 0
	reg, err := p.RegisterHunter(ctx, req)
	require.NoError(t, err)
	require.Zero(t, reg.FragmentViewRecipeVersion)
	batch, _ := fragmentReplayExample(t, open, 0)
	batch.Packets[0].OfflineFragmentOriginals.ReassembledView = &data.PacketViewRecipe{Version: 1, Steps: []*data.PacketViewStep{{Kind: data.PacketViewStep_VXLAN_EXTRACT}}}
	run := func(batches ...*data.PacketBatch) ([]*data.StreamControl, error) {
		t.Helper()
		stream := &mockStreamPacketsServer{ctx: ctx, recvBatches: batches}
		err := p.StreamPackets(stream)
		return stream.sentControls, err
	}
	controls, err := run(open, batch)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Len(t, controls, 1)
	require.Zero(t, controls[0].FragmentViewRecipeVersion)
	require.Zero(t, p.hunterManager.GetAll(edge)[0].PacketsReceived)
	req.FragmentViewRecipeVersion = 1
	_, err = p.RegisterHunter(t.Context(), req)
	require.Equal(t, codes.Unauthenticated, status.Code(err))
	reg, err = p.RegisterHunter(ctx, req)
	require.NoError(t, err)
	require.EqualValues(t, 1, reg.FragmentViewRecipeVersion)
	controls, err = run(open)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Empty(t, controls, "a reconnect cannot upgrade the same pass")

	controls, err = run(&data.PacketBatch{HunterId: edge})
	require.ErrorIs(t, err, io.EOF)
	require.Len(t, controls, 1)
	require.Zero(t, controls[0].FragmentViewRecipeVersion, "ordinary packet readiness has no physical recipe capability")
	next := proto.Clone(open).(*data.PacketBatch)
	next.CaptureEpoch = "next"
	batch.CaptureEpoch = next.CaptureEpoch
	controls, err = run(next, batch)
	require.Equal(t, codes.InvalidArgument, status.Code(err), "matching the profile cannot turn an ordinary UDP datagram into VXLAN")
	require.Len(t, controls, 1)
	require.EqualValues(t, 1, controls[0].FragmentViewRecipeVersion)
	require.Zero(t, p.hunterManager.GetAll(edge)[0].PacketsReceived)

	req.FragmentViewRecipeVersion = 0
	_, err = p.RegisterHunter(ctx, req)
	require.NoError(t, err)
	controls, err = run(next)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Empty(t, controls, "a reconnect cannot downgrade the same pass")
}
