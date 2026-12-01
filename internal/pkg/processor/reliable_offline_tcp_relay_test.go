//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/streamregistration"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type tcpCustodyRelayWitness struct {
	grpc.ServerStream
	opens, batches *atomic.Uint64
	adjustControl  func(*data.ReliablePacketControl)
}

func (s tcpCustodyRelayWitness) RecvMsg(output any) error {
	if err := s.ServerStream.RecvMsg(output); err != nil {
		return err
	}
	if output.(*data.ReliablePacketMessage).Batch != nil {
		s.batches.Add(1)
	} else {
		s.opens.Add(1)
	}
	return nil
}

func (s tcpCustodyRelayWitness) SendMsg(input any) error {
	control := proto.CloneOf(input.(*data.ReliablePacketControl))
	s.adjustControl(control)
	return s.ServerStream.SendMsg(control)
}

func TestReliableOfflineTCPRelayFencesProfileDelegationAndReceipts(t *testing.T) {
	const edgeID, relayID, terminalID = "edge", "relay", "terminal"
	for _, test := range []struct {
		boundary    string
		code        codes.Code
		wantOpens   uint64
		wantBatches uint64
	}{
		{boundary: "legacy registration", code: codes.FailedPrecondition},
		{boundary: "readiness downgrade", code: codes.FailedPrecondition, wantOpens: 1},
		{boundary: "missing delegation", code: codes.PermissionDenied, wantOpens: 1},
		{boundary: "changed contributor", code: codes.InvalidArgument, wantOpens: 1},
		{boundary: "current capture authority", code: codes.FailedPrecondition, wantOpens: 1},
		{boundary: "wrong receipt authority", code: codes.FailedPrecondition, wantOpens: 1, wantBatches: 1},
		{boundary: "signed terminal custody", code: codes.OK, wantOpens: 1, wantBatches: 1},
	} {
		t.Run(test.boundary, func(t *testing.T) {
			pki := newRelayTestPKI(t)
			terminalPair, terminalCert, terminalKey := pki.identity(t, terminalID)
			store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: terminalID, Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 16 << 10, MaxRecords: 8, MaxSessions: 4, MaxLossRanges: 4}
			require.NoError(t, packetreceipt.Initialize(store))
			origins := map[string][]string{relayID: {edgeID}}
			if test.boundary == "missing delegation" {
				origins[relayID] = []string{"another-origin"}
			}
			terminal, err := newTestProcessor(t, Config{
				ProcessorID: terminalID, ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: terminalCert, TLSKeyFile: terminalKey, TLSCAFile: pki.caFile,
				RelayOrigins:  origins,
				PacketCustody: PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: terminalID, SigningCertificate: terminalCert, SigningKey: terminalKey},
			})
			require.NoError(t, err)
			var opens, batches atomic.Uint64
			terminalAddr := serveRelayTestProcessor(t, terminal, terminalPair, pki.pool,
				grpc.UnaryInterceptor(func(ctx context.Context, request any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
					if registration, ok := request.(*management.ProcessorRegistration); ok && test.boundary == "legacy registration" {
						registration.ReliableOfflineTcpOriginalsVersion = 0
					}
					return handler(ctx, request)
				}),
				grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
					if info.FullMethod == data.ReliablePacketService_StreamReliablePackets_FullMethodName {
						stream = tcpCustodyRelayWitness{ServerStream: stream, opens: &opens, batches: &batches, adjustControl: func(control *data.ReliablePacketControl) {
							switch test.boundary {
							case "readiness downgrade":
								control.OfflineTcpOriginalsVersion = 0
							case "wrong receipt authority":
								if control.GetReceipt().GetSequence() != 0 {
									control.Receipt.AuthorityId = relayID
								}
							}
						}}
					}
					return handler(srv, stream)
				}),
			)
			relayPair, relayCert, relayKey := pki.identity(t, relayID)
			relay, err := newTestProcessor(t, Config{
				ProcessorID: relayID, ListenAddr: "127.0.0.1:0", UpstreamAddr: terminalAddr, TLSEnabled: true, TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: relayCert, TLSKeyFile: relayKey,
			})
			require.NoError(t, err)
			relayAddr := serveRelayTestProcessor(t, relay, relayPair, pki.pool)
			require.NoError(t, relay.upstreamManager.Start())
			require.Eventually(t, relay.upstreamManager.IsConnected, 5*time.Second, time.Millisecond)
			edgePair, _, _ := pki.identity(t, edgeID)
			conn, err := grpc.NewClient(relayAddr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
				MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{edgePair}, RootCAs: pki.pool,
			})))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, conn.Close()) })
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			const version = packetwire.OfflineTCPOriginalsVersion
			registration, err := management.NewManagementServiceClient(conn).RegisterHunter(ctx, &management.HunterRegistration{
				HunterId: edgeID, RawLinkTypeBits: 32, PacketViewProfile: 1, PacketStreamRegistrationVersion: streamregistration.Version,
				OfflineProvenanceVersion: 1, OfflineTcpOriginalsVersion: version, ReliableOfflineTcpOriginals: true,
			})
			if test.boundary == "legacy registration" {
				require.Equal(t, test.code, status.Code(err), "%v", err)
				require.ErrorContains(t, err, packetwire.ErrOfflineTCPOriginalsUnsupported.Error())
				require.Zero(t, opens.Load())
				require.Zero(t, batches.Load())
				require.Zero(t, terminal.packetCustody.store.Stats().PendingRecords)
				require.Empty(t, relay.packetBatchReports().GetReports())
				return
			}
			require.NoError(t, err)
			require.Equal(t, version, registration.OfflineTcpOriginalsVersion)
			stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(streamregistration.Packet.WithGeneration(ctx, registration.PacketStreamGeneration))
			require.NoError(t, err)
			id := &data.RawPacketIdentity{SourceId: edgeID, ProducerSessionId: "sender", CaptureEpoch: "delivery", DestinationId: terminalID, AckScope: "central"}
			require.NoError(t, stream.Send(&data.ReliablePacketMessage{
				Identity: id, ProtocolVersion: packetreceipt.ProtocolVersion, RawLinkTypeBits: 32, PacketViewProfile: 1,
				SessionRetirementVersion: packetreceipt.SessionRetirementVersion, OfflineProvenanceVersion: 1, OfflineTcpOriginalsVersion: version,
			}))
			ready, err := stream.Recv()
			if test.boundary == "readiness downgrade" || test.boundary == "missing delegation" {
				require.Equal(t, test.code, status.Code(err), "%v", err)
				require.Nil(t, ready)
			} else {
				require.NoError(t, err)
				verifier, err := packetreceipt.LoadVerifier(terminalID, terminalCert)
				require.NoError(t, err)
				require.NoError(t, verifier.Verify(ready.Receipt, id, nil))
				require.Equal(t, version, ready.OfflineTcpOriginalsVersion)
				batch, _ := reliableOfflineTCPExample(t, id)
				message := &data.ReliablePacketMessage{Identity: id, ProtocolVersion: packetreceipt.ProtocolVersion, Batch: batch}
				if test.boundary == "changed contributor" {
					record := batch.Packets[0].OfflineTcpOriginals.Records[0].Data
					record[len(record)-1] ^= 0xff
				}
				message.CurrentCapture = test.boundary == "current capture authority"
				require.NoError(t, stream.Send(message))
				receipt, err := stream.Recv()
				require.Equal(t, test.code, status.Code(err), "%v", err)
				if test.code == codes.OK {
					require.NoError(t, verifier.Verify(receipt.Receipt, id, batch))
					pending, err := terminal.packetCustody.store.Pending(1)
					require.NoError(t, err)
					require.Len(t, pending, 1)
					require.True(t, proto.Equal(batch, pending[0].Batch))
				} else {
					require.Nil(t, receipt)
				}
			}
			require.Equal(t, test.wantOpens, opens.Load())
			require.Equal(t, test.wantBatches, batches.Load())
			require.EqualValues(t, test.wantBatches, terminal.packetCustody.store.Stats().PendingRecords)
			reports := relay.packetBatchReports().GetReports()
			require.Len(t, reports, int(test.wantBatches), "publish relay telemetry only for verified batches")
			if len(reports) > 0 {
				require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, reports[0].Replay)
			}
			require.Nil(t, relay.packetCustody)
			require.Zero(t, relay.packetsReceived.Load())
			require.Zero(t, relay.hunterManager.GetAll(edgeID)[0].PacketsReceived)
		})
	}
}
