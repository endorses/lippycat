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

type fragmentRelayWitness struct {
	grpc.ServerStream
	opens, batches  *atomic.Uint64
	removeReadiness bool
	live            bool
}

func (s fragmentRelayWitness) RecvMsg(output any) error {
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

func (s fragmentRelayWitness) SendMsg(input any) error {
	control := input.(*data.ReliablePacketControl)
	if s.removeReadiness {
		control = proto.CloneOf(control)
		if s.live {
			control.LiveFragmentOriginalsVersion = 0
		} else {
			control.FragmentOriginalsVersion, control.FragmentViewRecipeVersion = 0, 0
		}
	}
	return s.ServerStream.SendMsg(control)
}

func TestReliableFragmentRelayRefusesDowngradesAndInvalidGroups(t *testing.T) {
	testReliableFragmentRelayRefusal(t, false)
}

func TestReliableLiveFragmentRelayRefusesDowngradesAndInvalidGroups(t *testing.T) {
	testReliableFragmentRelayRefusal(t, true)
}

func testReliableFragmentRelayRefusal(t *testing.T, live bool) {
	t.Helper()
	boundaries := []string{"registration", "readiness", "physical contributor"}
	if live {
		boundaries = append(boundaries, "current capture authority")
	}
	for _, boundary := range boundaries {
		t.Run(boundary, func(t *testing.T) {
			const edgeID, relayID, centralID = "edge", "relay", "central"
			pki := newRelayTestPKI(t)
			centralPair, centralCert, centralKey := pki.identity(t, centralID)
			store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: centralID, Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 16 << 10, MaxRecords: 8, MaxSessions: 4, MaxLossRanges: 4}
			require.NoError(t, packetreceipt.Initialize(store))
			central, err := newTestProcessor(t, Config{
				ProcessorID: centralID, ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: centralCert, TLSKeyFile: centralKey, TLSCAFile: pki.caFile,
				RelayOrigins:  map[string][]string{relayID: {edgeID}},
				PacketCustody: PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: centralID, SigningCertificate: centralCert, SigningKey: centralKey},
			})
			require.NoError(t, err)
			var opens, batches atomic.Uint64
			centralAddr := serveRelayTestProcessor(t, central, centralPair, pki.pool,
				grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
					if registration, ok := req.(*management.ProcessorRegistration); ok && boundary == "registration" {
						if live {
							registration.LiveFragmentOriginalsVersion = 0
						} else {
							registration.FragmentOriginalsVersion, registration.FragmentViewRecipeVersion = 0, 0
						}
					}
					return handler(ctx, req)
				}),
				grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
					if info.FullMethod == data.ReliablePacketService_StreamReliablePackets_FullMethodName {
						stream = fragmentRelayWitness{ServerStream: stream, opens: &opens, batches: &batches, removeReadiness: boundary == "readiness", live: live}
					}
					return handler(srv, stream)
				}),
			)
			relayPair, relayCert, relayKey := pki.identity(t, relayID)
			relay, err := newTestProcessor(t, Config{ProcessorID: relayID, ListenAddr: "127.0.0.1:0", UpstreamAddr: centralAddr, TLSEnabled: true, TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: relayCert, TLSKeyFile: relayKey})
			require.NoError(t, err)
			relayAddr := serveRelayTestProcessor(t, relay, relayPair, pki.pool)
			require.NoError(t, relay.upstreamManager.Start())
			require.Eventually(t, relay.upstreamManager.IsConnected, 5*time.Second, time.Millisecond)
			edgePair, _, _ := pki.identity(t, edgeID)
			conn, err := grpc.NewClient(relayAddr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{edgePair}, RootCAs: pki.pool})))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, conn.Close()) })
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			id := &data.RawPacketIdentity{SourceId: edgeID, ProducerSessionId: "sender", CaptureEpoch: "delivery", DestinationId: centralID, AckScope: "central"}
			request := &management.HunterRegistration{HunterId: edgeID, RawLinkTypeBits: 32, PacketViewProfile: 1, PacketStreamRegistrationVersion: 1}
			open := &data.ReliablePacketMessage{Identity: id, ProtocolVersion: 1, RawLinkTypeBits: 32, PacketViewProfile: 1}
			profileErr := packetwire.ErrFragmentOriginalsUnsupported
			if live {
				request.LiveFragmentOriginalsVersion, request.ReliableLiveFragmentCapture = 1, true
				open.LiveFragmentOriginalsVersion = 1
				profileErr = packetwire.ErrLiveFragmentOriginalsUnsupported
			} else {
				request.OfflineProvenanceVersion, request.FragmentOriginalsVersion, request.FragmentViewRecipeVersion, request.ReliableFragmentReplay = 1, 1, 1, true
				open.OfflineProvenanceVersion, open.FragmentOriginalsVersion, open.FragmentViewRecipeVersion, open.SessionRetirementVersion = 1, 1, 1, 1
			}
			registration, err := management.NewManagementServiceClient(conn).RegisterHunter(ctx, request)
			require.NoError(t, err)
			require.True(t, registration.Accepted)
			stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(streamregistration.Packet.WithGeneration(ctx, registration.PacketStreamGeneration))
			require.NoError(t, err)
			require.NoError(t, stream.Send(open))
			ready, err := stream.Recv()
			if boundary == "physical contributor" || boundary == "current capture authority" {
				require.NoError(t, err)
				verifier, err := packetreceipt.LoadVerifier(centralID, centralCert)
				require.NoError(t, err)
				require.NoError(t, verifier.Verify(ready.Receipt, id, nil))
				var batch *data.PacketBatch
				var record []byte
				if live {
					batch, _ = liveFragmentFixture(t, edgeID, 0)
					batch.Sequence = 1
					record = batch.Packets[0].LiveFragmentOriginals.Records[0].Data
				} else {
					batch, _ = fragmentReplayExample(t, &data.PacketBatch{HunterId: edgeID, ProducerSessionId: id.ProducerSessionId, CaptureEpoch: id.CaptureEpoch}, 1)
					record = batch.Packets[0].OfflineFragmentOriginals.Records[0].Data
				}
				message := &data.ReliablePacketMessage{Identity: id, ProtocolVersion: 1, Batch: batch}
				code := codes.InvalidArgument
				if boundary == "physical contributor" {
					record[len(record)-1] ^= 0xff
				} else {
					message.CurrentCapture = true
					code = codes.FailedPrecondition
				}
				require.NoError(t, stream.Send(message))
				refused, err := stream.Recv()
				require.Nil(t, refused)
				require.Equal(t, code, status.Code(err))
			} else {
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				require.ErrorContains(t, err, profileErr.Error())
				require.Nil(t, ready)
			}
			if boundary == "registration" {
				require.Zero(t, opens.Load(), "the incompatible hop must not receive the exact open")
			} else {
				require.EqualValues(t, 1, opens.Load())
			}
			require.Zero(t, batches.Load(), "the relay must refuse before forwarding any payload")
			require.Zero(t, central.packetCustody.store.Stats().PendingRecords)
			require.Nil(t, relay.packetCustody)
			require.NoError(t, relay.Shutdown())
		})
	}
}
