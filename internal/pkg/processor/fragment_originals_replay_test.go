//go:build processor || tap || all

package processor

import (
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
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	pcapwriter "github.com/endorses/lippycat/internal/pkg/processor/pcap"
	"github.com/endorses/lippycat/internal/pkg/processor/upstream"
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
	const edge = "edge.example.test"
	out := filepath.Join(t.TempDir(), "received.pcap")
	p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", WriteFile: out, MaxSubscribers: 1})
	require.NoError(t, err)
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
	wire, records := fragmentReplayExample(t, open)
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
	req.FragmentOriginalsVersion = 1
	reg, err = mgmt.RegisterHunter(ctx, req)
	require.NoError(t, err)
	require.EqualValues(t, 1, reg.FragmentOriginalsVersion)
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
	require.NoError(t, rpc.CloseSend())
	_, err = rpc.Recv()
	require.ErrorIs(t, err, io.EOF)
	require.EqualValues(t, 1, p.hunterManager.GetAll(edge)[0].PacketsReceived)
	_, err = subscriber.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "file-view-only monitor must refuse the group without downgrading it")
	f, err := os.Open(out)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	reader, err := pcapgo.NewReader(f)
	require.NoError(t, err)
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

func fragmentReplayExample(t *testing.T, open *data.PacketBatch) (*data.PacketBatch, [][]byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "capture.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(f)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeRaw))
	var records [][]byte
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Id: 2, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}, FragOffset: 1}
	for i, part := range [][]byte{[]byte("payload!"), {0, 80, 0, 81, 0, 16, 0, 0}} {
		b := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, gopacket.Payload(part)))
		records = append(records, b.Bytes())
		require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100-int64(i), 37), CaptureLength: len(b.Bytes()), Length: len(b.Bytes()) + i}, b.Bytes()))
		ip.Flags, ip.FragOffset = layers.IPv4MoreFragments, 0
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
	batch, err := grpcadapter.ToPacketBatchWithOfflineFragmentOriginals(&pipeline.PacketBatch{Source: pipeline.SourceProvenance{NodeID: open.HunterId, ProducerSessionID: open.ProducerSessionId, CaptureEpoch: open.CaptureEpoch}, Sequence: 1, Packets: envelopes})
	require.NoError(t, err)
	require.NotNil(t, batch.Packets[0].OfflineFragmentOriginals)
	return batch, records
}
