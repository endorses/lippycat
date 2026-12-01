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

func TestReliableLiveTCPFragmentRelayFencesSignedReadinessAndCustody(t *testing.T) {
	const edgeID, relayID, terminalID = "live-edge", "live-relay", "live-terminal"
	const version = packetwire.LiveTCPFragmentOriginalsVersion
	for _, test := range []struct {
		name        string
		changeReply func(*data.ReliablePacketControl)
		changeInput func(*data.ReliablePacketMessage)
		code        codes.Code
		wantBatches uint64
		wantReady   bool
	}{
		{
			name: "missing signed selector",
			changeReply: func(reply *data.ReliablePacketControl) {
				reply.Receipt.LiveTcpOriginalsVersion = 0
			},
			code: codes.FailedPrecondition,
		},
		{
			name: "wrong retained group version",
			changeInput: func(message *data.ReliablePacketMessage) {
				message.Batch.Packets[0].LiveTcpOriginals.Version = packetwire.LiveTCPOriginalsVersion
			},
			code: codes.FailedPrecondition, wantReady: true,
		},
		{
			name: "wrong fragment membership",
			changeInput: func(message *data.ReliablePacketMessage) {
				group := message.Batch.Packets[0].LiveTcpOriginals
				group.Records[0].FragmentCompletionOrdinal = proto.Uint64(group.CompletionOrdinal)
			},
			code: codes.InvalidArgument, wantReady: true,
		},
		{
			name:        "current capture authority on a physical group",
			changeInput: func(message *data.ReliablePacketMessage) { message.CurrentCapture = true },
			code:        codes.FailedPrecondition, wantReady: true,
		},
		{
			name: "selection proof on fallback",
			changeInput: func(message *data.ReliablePacketMessage) {
				packet := message.Batch.Packets[0]
				packet.LiveTcpOriginals = nil
				packet.CaptureSelectionProof = []byte{1}
			},
			code: codes.FailedPrecondition, wantReady: true,
		},
		{
			name: "selector on data receipt",
			changeReply: func(reply *data.ReliablePacketControl) {
				if reply.Receipt.Sequence != 0 {
					reply.Receipt.LiveTcpOriginalsVersion = version
				}
			},
			code: codes.FailedPrecondition, wantBatches: 1, wantReady: true,
		},
		{name: "terminal custody", code: codes.OK, wantBatches: 1, wantReady: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			pki := newRelayTestPKI(t)
			pair, cert, key := pki.identity(t, terminalID)
			store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: terminalID, Protection: "private",
				MaxBytes: 1 << 20, MaxRecordBytes: 16 << 10, MaxRecords: 8, MaxSessions: 4, MaxLossRanges: 4}
			require.NoError(t, packetreceipt.Initialize(store))
			terminal, err := newTestProcessor(t, Config{
				ProcessorID: terminalID, ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: cert, TLSKeyFile: key, TLSCAFile: pki.caFile,
				RelayOrigins:  map[string][]string{relayID: {edgeID}},
				PacketCustody: PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: terminalID, SigningCertificate: cert, SigningKey: key},
			})
			require.NoError(t, err)
			var opens, batches atomic.Uint64
			terminalAddr := serveRelayTestProcessor(t, terminal, pair, pki.pool,
				grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
					if info.FullMethod == data.ReliablePacketService_StreamReliablePackets_FullMethodName {
						stream = tcpCustodyRelayWitness{ServerStream: stream, opens: &opens, batches: &batches, adjustControl: func(control *data.ReliablePacketControl) {
							if test.changeReply != nil {
								test.changeReply(control)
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
			require.Eventually(t, func() bool {
				return relay.upstreamManager.SupportsReliableLiveTCPOriginalsVersion(version)
			}, 5*time.Second, time.Millisecond)
			edgePair, _, _ := pki.identity(t, edgeID)
			conn, err := grpc.NewClient(relayAddr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
				MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{edgePair}, RootCAs: pki.pool,
			})))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, conn.Close()) })
			registration, err := management.NewManagementServiceClient(conn).RegisterHunter(t.Context(), &management.HunterRegistration{
				HunterId: edgeID, RawLinkTypeBits: 32, PacketViewProfile: 1, PacketStreamRegistrationVersion: streamregistration.Version,
				LiveTcpOriginalsVersion: version, ReliableLiveTcpCapture: true,
			})
			require.NoError(t, err)
			require.Equal(t, version, registration.LiveTcpOriginalsVersion)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(streamregistration.Packet.WithGeneration(ctx, registration.PacketStreamGeneration))
			require.NoError(t, err)
			batch := liveTCPOriginalsFixture(t, edgeID)
			batch.Packets[0].LiveTcpOriginals.Version = version
			id := &data.RawPacketIdentity{
				SourceId: edgeID, ProducerSessionId: batch.ProducerSessionId, CaptureEpoch: batch.CaptureEpoch, DestinationId: terminalID, AckScope: "central",
			}
			require.NoError(t, stream.Send(&data.ReliablePacketMessage{
				Identity: id, ProtocolVersion: packetreceipt.ProtocolVersion, RawLinkTypeBits: 32, PacketViewProfile: 1, LiveTcpOriginalsVersion: version,
			}))
			reply, err := stream.Recv()
			if test.wantReady {
				require.NoError(t, err)
				require.Equal(t, version, reply.Receipt.LiveTcpOriginalsVersion)
				verifier, err := packetreceipt.LoadVerifier(terminalID, cert)
				require.NoError(t, err)
				require.NoError(t, verifier.Verify(reply.Receipt, id, nil))
				message := &data.ReliablePacketMessage{Identity: id, ProtocolVersion: packetreceipt.ProtocolVersion, Batch: batch}
				if test.changeInput != nil {
					test.changeInput(message)
				}
				require.NoError(t, stream.Send(message))
				reply, err = stream.Recv()
				if test.code == codes.OK {
					require.NoError(t, err)
					require.NoError(t, verifier.Verify(reply.Receipt, id, batch))
					pending, err := terminal.packetCustody.store.Pending(1)
					require.NoError(t, err)
					require.Len(t, pending, 1)
					require.True(t, proto.Equal(batch, pending[0].Batch))
				} else {
					require.Equal(t, test.code, status.Code(err), "%v", err)
				}
			} else {
				require.Equal(t, test.code, status.Code(err), "%v", err)
			}
			require.EqualValues(t, 1, opens.Load())
			require.Equal(t, test.wantBatches, batches.Load())
			require.EqualValues(t, test.wantBatches, terminal.packetCustody.store.Stats().PendingRecords)
			require.Nil(t, relay.packetCustody)
			require.Zero(t, relay.packetsReceived.Load())
		})
	}
}
