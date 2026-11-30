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
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestReliableFragmentCustodyVerifiesBeforeReceiptAndRecoversPCAP(t *testing.T) {
	for _, variant := range []struct {
		name   string
		recipe uint32
		link   layers.LinkType
		scope  string
	}{{name: "plain IPv4", link: layers.LinkTypeRaw, scope: "receiver"}, {name: "IPv6 with VXLAN", recipe: 1, link: layers.LinkTypeEthernet, scope: "central"}} {
		t.Run(variant.name, func(t *testing.T) {
			const edge, destination = "edge", "central"
			pki := newRelayTestPKI(t)
			processorPair, cert, key := pki.identity(t, destination)
			clientPair, _, _ := pki.identity(t, edge)
			store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: destination, Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 16384, MaxRecords: 8, MaxSessions: 4, MaxLossRanges: 4}
			require.NoError(t, packetreceipt.Initialize(store))
			config := Config{ProcessorID: destination, ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: cert, TLSKeyFile: key, TLSCAFile: pki.caFile,
				MaxSubscribers: 1, PacketCustody: PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: destination, SigningCertificate: cert, SigningKey: key}}
			p, err := newTestProcessor(t, config)
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			connect := func(processor *Processor) *grpc.ClientConn {
				t.Helper()
				address := serveRelayTestProcessor(t, processor, processorPair, pki.pool)
				conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{clientPair}, RootCAs: pki.pool})))
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, conn.Close()) })
				return conn
			}
			conn := connect(p)
			mgmt := management.NewManagementServiceClient(conn)
			client := data.NewReliablePacketServiceClient(conn)
			verifier, err := packetreceipt.LoadVerifier(destination, cert)
			require.NoError(t, err)
			id := &data.RawPacketIdentity{SourceId: edge, ProducerSessionId: "session", CaptureEpoch: "epoch", DestinationId: destination, AckScope: variant.scope}
			batch, physical := fragmentReplayExample(t, &data.PacketBatch{HunterId: edge, ProducerSessionId: id.ProducerSessionId, CaptureEpoch: id.CaptureEpoch}, variant.recipe)
			legacy := proto.Clone(batch.Packets[0]).(*data.CapturedPacket)
			legacy.OfflineFragmentOriginals = nil
			legacy.OfflineProvenance.PhysicalOrdinal++
			legacy.OfflineProvenance.LogicalSequence++
			batch.Packets = append(batch.Packets, legacy)
			open := &data.ReliablePacketMessage{Identity: id, ProtocolVersion: 1, RawLinkTypeBits: 32, PacketViewProfile: 1, SessionRetirementVersion: 1, OfflineProvenanceVersion: 1}
			registration := &management.HunterRegistration{HunterId: edge, RawLinkTypeBits: 32, PacketViewProfile: 1, OfflineProvenanceVersion: 1}
			register := func() {
				t.Helper()
				response, err := mgmt.RegisterHunter(ctx, registration)
				require.NoError(t, err)
				require.True(t, response.Accepted)
				require.Equal(t, registration.FragmentOriginalsVersion, response.FragmentOriginalsVersion)
				require.Equal(t, registration.FragmentViewRecipeVersion, response.FragmentViewRecipeVersion)
			}
			admit := func() data.ReliablePacketService_StreamReliablePacketsClient {
				t.Helper()
				stream, err := client.StreamReliablePackets(ctx)
				require.NoError(t, err)
				require.NoError(t, stream.Send(open))
				ready, err := stream.Recv()
				require.NoError(t, err)
				require.NoError(t, verifier.Verify(ready.Receipt, id, nil))
				require.Zero(t, ready.Receipt.Sequence)
				require.Equal(t, open.FragmentOriginalsVersion, ready.FragmentOriginalsVersion)
				require.Equal(t, open.FragmentViewRecipeVersion, ready.FragmentViewRecipeVersion)
				return stream
			}
			message := &data.ReliablePacketMessage{Identity: id, ProtocolVersion: 1, Batch: batch}
			register()
			stream := admit()
			require.NoError(t, stream.Send(message))
			_, err = stream.Recv()
			require.Equal(t, codes.FailedPrecondition, status.Code(err), "prepared offline provenance alone cannot admit groups")
			require.Zero(t, p.packetCustody.store.FragmentOriginalsVersion())
			require.Zero(t, p.packetCustody.store.Stats().PendingRecords)

			registration.FragmentOriginalsVersion, registration.FragmentViewRecipeVersion = 1, 1
			register()
			stream, err = client.StreamReliablePackets(ctx)
			require.NoError(t, err)
			require.NoError(t, stream.Send(open))
			_, err = stream.Recv()
			require.Equal(t, codes.FailedPrecondition, status.Code(err), "open cannot omit the registered fragment contract")
			require.Zero(t, p.packetCustody.store.FragmentOriginalsVersion())
			open.FragmentOriginalsVersion, open.FragmentViewRecipeVersion = 1, 1
			upstreamOpen := proto.Clone(open).(*data.ReliablePacketMessage)
			upstreamOpen.Identity.AckScope, upstreamOpen.Identity.DestinationId = "central", "upstream"
			stream, err = client.StreamReliablePackets(ctx)
			require.NoError(t, err)
			require.NoError(t, stream.Send(upstreamOpen))
			_, err = stream.Recv()
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			require.ErrorContains(t, err, "relay does not support physical fragment custody")
			require.Zero(t, p.packetCustody.store.FragmentOriginalsVersion())

			replacementPair, _, _ := pki.identity(t, edge)
			replacementConn, err := grpc.NewClient(conn.Target(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{replacementPair}, RootCAs: pki.pool})))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, replacementConn.Close()) })
			stream, err = data.NewReliablePacketServiceClient(replacementConn).StreamReliablePackets(ctx)
			require.NoError(t, err)
			require.NoError(t, stream.Send(open))
			_, err = stream.Recv()
			require.Equal(t, codes.PermissionDenied, status.Code(err), "an unrelated leaf with the same identity cannot open the contract")
			require.Zero(t, p.packetCustody.store.FragmentOriginalsVersion())
			liPolicy, err := proto.Marshal(&management.SignedPolicySnapshot{Snapshot: &management.PolicySnapshot{OwnerKind: "li"}})
			require.NoError(t, err)
			for _, refused := range []struct {
				name   string
				code   codes.Code
				adjust func(*data.ReliablePacketMessage)
			}{
				{"changed contributor", codes.InvalidArgument, func(candidate *data.ReliablePacketMessage) {
					record := candidate.Batch.Packets[0].OfflineFragmentOriginals.Records[0]
					record.Data[len(record.Data)-1] ^= 0xff
				}},
				{"post-open offer", codes.InvalidArgument, func(candidate *data.ReliablePacketMessage) { candidate.FragmentOriginalsVersion = 1 }},
				{"LI owner", codes.PermissionDenied, func(candidate *data.ReliablePacketMessage) { candidate.Batch.SignedCapturePolicy = liPolicy }},
			} {
				stream = admit()
				candidate := proto.Clone(message).(*data.ReliablePacketMessage)
				refused.adjust(candidate)
				require.NoError(t, stream.Send(candidate))
				_, err = stream.Recv()
				require.Equal(t, refused.code, status.Code(err), refused.name)
				require.Zero(t, p.packetCustody.store.Stats().PendingRecords)
				require.Zero(t, p.hunterManager.GetAll(edge)[0].PacketsReceived)
			}
			stream = admit()
			require.EqualValues(t, 1, p.packetCustody.store.FragmentOriginalsVersion())
			require.NoError(t, stream.Send(message))
			receipt, err := stream.Recv()
			require.NoError(t, err)
			require.NoError(t, verifier.Verify(receipt.Receipt, id, batch))
			require.Zero(t, receipt.FragmentOriginalsVersion)
			require.Zero(t, receipt.FragmentViewRecipeVersion)
			require.NoError(t, stream.CloseSend())
			_, err = stream.Recv()
			require.ErrorIs(t, err, io.EOF)
			require.EqualValues(t, 2, p.hunterManager.GetAll(edge)[0].PacketsReceived)
			require.NoError(t, p.Shutdown())

			// The accepted record is still pending when the receiver reopens.
			p, err = newTestProcessor(t, config)
			require.NoError(t, err)
			conn = connect(p)
			mgmt, client = management.NewManagementServiceClient(conn), data.NewReliablePacketServiceClient(conn)
			register()
			stream = admit()
			require.NoError(t, stream.Send(message))
			duplicate, err := stream.Recv()
			require.NoError(t, err)
			require.NoError(t, verifier.Verify(duplicate.Receipt, id, batch))
			require.True(t, proto.Equal(receipt.Receipt, duplicate.Receipt))
			require.NoError(t, stream.CloseSend())
			_, err = stream.Recv()
			require.ErrorIs(t, err, io.EOF)
			pending, err := p.packetCustody.store.Pending(1)
			require.NoError(t, err)
			require.Len(t, pending, 1)
			require.True(t, proto.Equal(batch, pending[0].Batch))
			decoded, err := p.packetCustody.decodePending(pending[0].Batch)
			require.NoError(t, err)
			require.True(t, decoded.HistoricalReplay)
			require.Equal(t, len(physical), decoded.Envelopes[0].FragmentOriginals.Len())
			require.Nil(t, decoded.Envelopes[1].FragmentOriginals)
			_, err = decodeTransportBatch(pending[0].Batch, packetwire.OfflineProvenanceVersion)
			require.ErrorIs(t, err, packetwire.ErrFragmentOriginalsUnsupported)
			path := filepath.Join(t.TempDir(), "received.pcap")
			p.pcapWriter, err = pcapwriter.NewWriter(path)
			require.NoError(t, err)
			p.pcapWriter.Start(ctx)
			subscriber, err := data.NewDataServiceClient(conn).SubscribePackets(ctx, &data.SubscribeRequest{ClientId: "file-view-only", PacketViewProfile: 1, OfflineProvenanceVersion: 1})
			require.NoError(t, err)
			require.Eventually(t, func() bool { return p.subscriberManager.Count() == 1 }, time.Second, time.Millisecond)
			p.startPacketCustody(ctx)
			require.Eventually(t, func() bool { return p.packetCustody.store.Stats().PendingRecords == 0 || p.filterProcessingBlocked() }, 5*time.Second, time.Millisecond)
			require.False(t, p.filterProcessingBlocked())
			require.EqualValues(t, 2, p.packetsReceived.Load())
			_, err = subscriber.Recv()
			require.Equal(t, codes.FailedPrecondition, status.Code(err))
			require.NoError(t, p.pcapWriter.Flush(ctx))
			file, err := os.Open(path)
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			reader, err := pcapgo.NewReader(file)
			require.NoError(t, err)
			require.Equal(t, variant.link, reader.LinkType())
			for i, original := range physical {
				frame, info, err := reader.ReadPacketData()
				require.NoError(t, err)
				require.Equal(t, original, frame)
				require.Equal(t, len(original)+i, info.Length)
				require.Equal(t, len(original), info.CaptureLength)
				require.True(t, time.Unix(100-int64(i), 37).Equal(info.Timestamp))
			}
			frame, info, err := reader.ReadPacketData()
			require.NoError(t, err)
			require.Equal(t, legacy.Data, frame)
			require.EqualValues(t, legacy.OriginalLength, info.Length)
			require.EqualValues(t, legacy.CaptureLength, info.CaptureLength)
			legacyTime, known, err := packetwire.PacketEffectiveTimestamp(legacy)
			require.NoError(t, err)
			require.True(t, known)
			require.True(t, legacyTime.Equal(info.Timestamp))
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}
