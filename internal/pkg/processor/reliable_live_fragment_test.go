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
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	pcapwriter "github.com/endorses/lippycat/internal/pkg/processor/pcap"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestReliableLiveFragmentsVerifyBeforeCustodyAndRecover(t *testing.T) {
	for _, variant := range []struct {
		name string
		file uint32
		link layers.LinkType
	}{
		{"IPv4 live only", 0, layers.LinkTypeRaw},
		{"IPv6 VXLAN with separate historical file batch", 1, layers.LinkTypeEthernet},
	} {
		t.Run(variant.name, func(t *testing.T) {
			const edge, destination = "live-edge", "live-central"
			pki := newRelayTestPKI(t)
			serverPair, cert, key := pki.identity(t, destination)
			clientPair, _, _ := pki.identity(t, edge)
			storeConfig := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: destination, Protection: "private",
				MaxBytes: 1 << 20, MaxRecordBytes: 32768, MaxRecords: 8, MaxSessions: 4, MaxLossRanges: 4}
			require.NoError(t, packetreceipt.Initialize(storeConfig))
			cfg := Config{ProcessorID: destination, ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: cert, TLSKeyFile: key, TLSCAFile: pki.caFile,
				PacketCustody: PacketCustodyConfig{Enabled: true, Store: storeConfig, AuthorityID: destination, SigningCertificate: cert, SigningKey: key}}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			connect := func(processor *Processor, pair tls.Certificate) *grpc.ClientConn {
				t.Helper()
				address := serveRelayTestProcessor(t, processor, serverPair, pki.pool)
				conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool})))
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, conn.Close()) })
				return conn
			}
			p, err := newTestProcessor(t, cfg)
			require.NoError(t, err)
			conn := connect(p, clientPair)
			verifier, err := packetreceipt.LoadVerifier(destination, cert)
			require.NoError(t, err)
			id := &data.RawPacketIdentity{SourceId: edge, ProducerSessionId: "sender", CaptureEpoch: "delivery", DestinationId: destination, AckScope: "receiver"}
			request := liveFragmentRequest(edge)
			request.ReliableLiveFragmentCapture = true
			request.OfflineProvenanceVersion = 1 // Registration offer permits a prior file backlog.
			request.ReliableFragmentReplay = variant.file != 0
			request.FragmentOriginalsVersion, request.FragmentViewRecipeVersion = variant.file, variant.file
			open := &data.ReliablePacketMessage{Identity: id, ProtocolVersion: 1, RawLinkTypeBits: 32, PacketViewProfile: 1,
				LiveFragmentOriginalsVersion: packetwire.LiveFragmentOriginalsVersion, OfflineProvenanceVersion: variant.file, FragmentOriginalsVersion: variant.file,
				FragmentViewRecipeVersion: variant.file, SessionRetirementVersion: variant.file, LearnedEvidenceVersions: []uint32{1}}
			register := func(conn *grpc.ClientConn) context.Context {
				t.Helper()
				reg, err := management.NewManagementServiceClient(conn).RegisterHunter(ctx, request)
				require.NoError(t, err)
				require.EqualValues(t, 1, reg.LiveFragmentOriginalsVersion)
				return streamregistration.Packet.WithGeneration(ctx, reg.PacketStreamGeneration)
			}
			sendOpen := func(conn *grpc.ClientConn, ctx context.Context, message *data.ReliablePacketMessage) data.ReliablePacketService_StreamReliablePacketsClient {
				t.Helper()
				stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
				require.NoError(t, err)
				require.NoError(t, stream.Send(message))
				return stream
			}
			streamCtx := register(conn)
			ordinaryStream, err := data.NewDataServiceClient(conn).StreamPackets(streamCtx)
			require.NoError(t, err)
			require.NoError(t, ordinaryStream.Send(&data.PacketBatch{HunterId: edge}))
			_, err = ordinaryStream.Recv()
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			omitted := proto.CloneOf(open)
			omitted.LiveFragmentOriginalsVersion = 0
			_, err = sendOpen(conn, streamCtx, omitted).Recv()
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			wrong := proto.CloneOf(open)
			wrong.Identity.AckScope, wrong.Identity.DestinationId = "central", "other"
			_, err = sendOpen(conn, streamCtx, wrong).Recv()
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			otherPair, _, _ := pki.identity(t, edge)
			_, err = sendOpen(connect(p, otherPair), streamCtx, open).Recv()
			require.Equal(t, codes.PermissionDenied, status.Code(err))
			require.Zero(t, p.packetCustody.store.LiveFragmentOriginalsVersion())

			admit := func() data.ReliablePacketService_StreamReliablePacketsClient {
				t.Helper()
				stream := sendOpen(conn, streamCtx, open)
				ready, err := stream.Recv()
				require.NoError(t, err)
				require.NoError(t, verifier.Verify(ready.Receipt, id, nil))
				require.Zero(t, ready.Receipt.Sequence)
				require.EqualValues(t, 1, ready.LiveFragmentOriginalsVersion)
				require.Equal(t, variant.file, ready.OfflineProvenanceVersion)
				require.Equal(t, variant.file, ready.FragmentOriginalsVersion)
				require.Empty(t, ready.LearnedEvidenceVersions)
				return stream
			}
			batch, physical := liveFragmentFixture(t, edge, variant.file)
			batch.Sequence = 2
			grouped := &data.ReliablePacketMessage{Identity: id, ProtocolVersion: 1, Batch: batch}
			file, _ := fragmentReplayExample(t, &data.PacketBatch{HunterId: edge, ProducerSessionId: id.ProducerSessionId, CaptureEpoch: id.CaptureEpoch}, variant.file)
			file.Sequence = 3
			liPolicy, err := proto.Marshal(&management.SignedPolicySnapshot{Snapshot: &management.PolicySnapshot{OwnerKind: "li"}})
			require.NoError(t, err)
			for _, refused := range []struct {
				code   codes.Code
				mutate func(*data.ReliablePacketMessage)
			}{
				{codes.FailedPrecondition, func(m *data.ReliablePacketMessage) { m.CurrentCapture = true }},
				{codes.InvalidArgument, func(m *data.ReliablePacketMessage) { m.LiveFragmentOriginalsVersion = 1 }},
				{codes.InvalidArgument, func(m *data.ReliablePacketMessage) { m.LearnedEvidenceVersions = []uint32{1} }},
				{codes.InvalidArgument, func(m *data.ReliablePacketMessage) { m.Batch.Packets = append(m.Batch.Packets, file.Packets[0]) }},
				{codes.PermissionDenied, func(m *data.ReliablePacketMessage) { m.Batch.SignedCapturePolicy = liPolicy }},
				{codes.FailedPrecondition, func(m *data.ReliablePacketMessage) { m.Batch.Packets[0].CaptureSelectionProof = []byte("claim") }},
				{codes.InvalidArgument, func(m *data.ReliablePacketMessage) {
					m.Batch.Packets[0].LiveFragmentOriginals.Records[0].Data[len(physical[0])-1] ^= 0xff
				}},
			} {
				bad := proto.CloneOf(grouped)
				refused.mutate(bad)
				stream := admit()
				require.NoError(t, stream.Send(bad))
				_, err := stream.Recv()
				require.Equal(t, refused.code, status.Code(err), "%v", err)
				require.Zero(t, p.packetCustody.store.Stats().HistoryRecords)
				require.Zero(t, p.hunterManager.GetAll(edge)[0].PacketsReceived)
			}

			stream := admit()
			ordinary := proto.CloneOf(batch)
			ordinary.Sequence = 1
			ordinary.Packets[0].LiveFragmentOriginals = nil
			accept := func(stream data.ReliablePacketService_StreamReliablePacketsClient, message *data.ReliablePacketMessage) *data.RawPacketReceipt {
				t.Helper()
				require.NoError(t, stream.Send(message))
				ack, err := stream.Recv()
				require.NoError(t, err)
				require.Zero(t, ack.LiveFragmentOriginalsVersion)
				require.NoError(t, verifier.Verify(ack.Receipt, id, message.Batch))
				return ack.Receipt
			}
			accept(stream, &data.ReliablePacketMessage{Identity: id, ProtocolVersion: 1, Batch: ordinary, CurrentCapture: true})
			reports := p.packetBatchReports().GetReports()
			require.Len(t, reports, 1)
			require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_DECLARED_CURRENT, reports[0].Replay)
			groupReceipt := accept(stream, grouped)
			reports = p.packetBatchReports().GetReports()
			require.Len(t, reports, 1)
			require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, reports[0].Replay)
			count := 2
			var fileReceipt *data.RawPacketReceipt
			if variant.file != 0 {
				fileReceipt = accept(stream, &data.ReliablePacketMessage{Identity: id, ProtocolVersion: 1, Batch: file})
				count++
			}
			require.True(t, p.packetCustody.current[captureRecordKey(id, 1)])
			require.False(t, p.packetCustody.current[captureRecordKey(id, 2)])
			require.EqualValues(t, count, p.hunterManager.GetAll(edge)[0].PacketsReceived)
			require.Equal(t, count, p.packetCustody.store.Stats().PendingRecords)
			require.NoError(t, stream.CloseSend())
			_, err = stream.Recv()
			require.ErrorIs(t, err, io.EOF)
			require.NoError(t, p.Shutdown())

			p, err = newTestProcessor(t, cfg)
			require.NoError(t, err)
			conn = connect(p, clientPair)
			streamCtx = register(conn)
			stream = admit()
			require.True(t, proto.Equal(groupReceipt, accept(stream, grouped)))
			if fileReceipt != nil {
				require.True(t, proto.Equal(fileReceipt, accept(stream, &data.ReliablePacketMessage{Identity: id, ProtocolVersion: 1, Batch: file})))
			}
			pending, err := p.packetCustody.store.Pending(4)
			require.NoError(t, err)
			require.Len(t, pending, count)
			restored, err := p.packetCustody.decodePending(pending[1].Batch)
			require.NoError(t, err)
			require.Zero(t, restored.OfflineProvenanceVersion)
			require.True(t, restored.HasLiveTransportFragments())
			require.Nil(t, restored.Envelopes[0].Source.PacketProvenance)
			require.Equal(t, "live-source", restored.Envelopes[0].Source.ObservationScope.CaptureEpoch())
			require.NoError(t, stream.CloseSend())
			_, err = stream.Recv()
			require.ErrorIs(t, err, io.EOF)

			out := filepath.Join(t.TempDir(), "recovered.pcap")
			p.pcapWriter, err = pcapwriter.NewWriter(out)
			require.NoError(t, err)
			p.pcapWriter.Start(ctx)
			p.startPacketCustody(ctx)
			require.Eventually(t, func() bool { return p.packetCustody.store.Stats().PendingRecords == 0 || p.filterProcessingBlocked() }, 5*time.Second, time.Millisecond)
			require.False(t, p.filterProcessingBlocked())
			require.EqualValues(t, count, p.packetsReceived.Load())
			require.NoError(t, p.pcapWriter.Flush(ctx))
			f, err := os.Open(out)
			require.NoError(t, err)
			defer func() { require.NoError(t, f.Close()) }()
			reader, err := pcapgo.NewReader(f)
			require.NoError(t, err)
			require.Equal(t, variant.link, reader.LinkType())
			first, _, err := reader.ReadPacketData()
			require.NoError(t, err)
			require.Equal(t, ordinary.Packets[0].Data, first)
			for range 1 + variant.file {
				for i, original := range physical {
					frame, info, err := reader.ReadPacketData()
					require.NoError(t, err)
					require.Equal(t, original, frame)
					require.Equal(t, len(original)+i, info.Length)
					require.Equal(t, len(original), info.CaptureLength)
					require.Equal(t, time.Unix(100-int64(i), 37).UnixNano(), info.Timestamp.UnixNano())
				}
			}
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}
