//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/processor/downstream"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

type limitedReliableServerStream struct {
	grpc.ServerStream
	bits uint32
}

func (s *limitedReliableServerStream) RecvMsg(message any) error {
	if err := s.ServerStream.RecvMsg(message); err != nil {
		return err
	}
	if open, ok := message.(*data.ReliablePacketMessage); ok && open.Batch == nil && len(open.Losses) == 0 && !open.RetireSession {
		bits, err := packetwire.NegotiateLinkTypeBits(open.RawLinkTypeBits, s.bits)
		if err != nil {
			return err
		}
		open.RawLinkTypeBits = packetwire.WireLinkTypeSelection(open.RawLinkTypeBits, bits)
	}
	return nil
}
func TestCentralReliableWidthIntersectsActualUpstreamAndPreservesCustody(t *testing.T) {
	for _, route := range []struct{ registered, ready uint32 }{{8, 8}, {32, 8}, {32, 32}} {
		upstreamBits := route.ready
		for _, offer := range []uint32{0, 8, 32} {
			t.Run(fmt.Sprintf("registration%d/ready%d/offer%d", route.registered, upstreamBits, offer), func(t *testing.T) {
				pki := newRelayTestPKI(t)
				pair, cert, key := pki.identity(t, "central")
				store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: "central", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxRecords: 16, MaxSessions: 4, MaxLossRanges: 4}
				require.NoError(t, packetreceipt.Initialize(store))
				central, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: cert, TLSKeyFile: key, TLSCAFile: pki.caFile, RelayOrigins: map[string][]string{"relay": {"edge"}}, PacketCustody: PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: "central", SigningCertificate: cert, SigningKey: key}})
				require.NoError(t, err)
				// The actual destination limits this relay's registered ingress. The relay
				// cannot widen it through its independent reliable stream offer.
				address := serveRelayTestProcessor(t, central, pair, pki.pool, grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
					if req, ok := req.(*management.ProcessorRegistration); ok {
						req.RawLinkTypeBits = route.registered
					}
					return handler(ctx, req)
				}), grpc.StreamInterceptor(func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
					return handler(srv, &limitedReliableServerStream{ServerStream: stream, bits: upstreamBits})
				}))
				pair, cert, key = pki.identity(t, "relay")
				relay, err := newTestProcessor(t, Config{ProcessorID: "relay", ListenAddr: "127.0.0.1:0", UpstreamAddr: address, TLSEnabled: true, TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: cert, TLSKeyFile: key})
				require.NoError(t, err)
				relayAddress := serveRelayTestProcessor(t, relay, pair, pki.pool)
				require.NoError(t, relay.upstreamManager.Start())
				require.Eventually(t, relay.upstreamManager.IsConnected, 5*time.Second, time.Millisecond)
				pair, _, _ = pki.identity(t, "edge")
				conn, err := grpc.NewClient(relayAddress, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool})))
				require.NoError(t, err)
				defer func() { require.NoError(t, conn.Close()) }()
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				registration, err := management.NewManagementServiceClient(conn).RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", RawLinkTypeBits: 32})
				require.NoError(t, err)
				require.EqualValues(t, 32, registration.RawLinkTypeBits)
				stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
				require.NoError(t, err)
				id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "session", CaptureEpoch: "epoch", DestinationId: "central", AckScope: "central"}
				require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, RawLinkTypeBits: offer}))
				ready, err := stream.Recv()
				require.NoError(t, err)
				expected, err := packetwire.NegotiateLinkTypeBits(offer, upstreamBits)
				require.NoError(t, err)
				require.Equal(t, packetwire.WireLinkTypeSelection(offer, expected), ready.RawLinkTypeBits)
				verifier, err := packetreceipt.LoadVerifier("central", central.config.PacketCustody.SigningCertificate)
				require.NoError(t, err)
				require.NoError(t, verifier.Verify(ready.Receipt, id, nil))
				batch := &data.PacketBatch{HunterId: "edge", ProducerSessionId: "session", CaptureEpoch: "epoch", Sequence: 1, Packets: []*data.CapturedPacket{{LinkType: 1, Data: []byte{1}}, {LinkType: 276, Data: []byte{2}}}}
				require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, Batch: batch}))
				receipt, err := stream.Recv()
				pending, pendingErr := central.packetCustody.store.Pending(4)
				require.NoError(t, pendingErr)
				if expected == 8 {
					require.Equal(t, codes.FailedPrecondition, status.Code(err))
					require.Empty(t, pending)
				} else {
					require.NoError(t, err)
					require.NoError(t, verifier.Verify(receipt.Receipt, id, batch))
					require.Zero(t, receipt.RawLinkTypeBits)
					require.Len(t, pending, 1)
					oldDigest, err := packetreceipt.BatchDigest(batch)
					require.NoError(t, err)
					newDigest, err := packetreceipt.BatchDigest(pending[0].Batch)
					require.NoError(t, err)
					require.Equal(t, oldDigest, newDigest)
				}
				require.NoError(t, relay.Shutdown())
			})
		}
	}
}

func TestDirectReliableRawWidthIntersectsSourceRegistration(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, cert, key := pki.identity(t, "central")
	store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: "central", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxRecords: 16, MaxSessions: 8, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(store))
	central, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: cert, TLSKeyFile: key, TLSCAFile: pki.caFile, PacketCustody: PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: "central", SigningCertificate: cert, SigningKey: key}})
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, central, pair, pki.pool)
	pair, _, _ = pki.identity(t, "edge")
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool})))
	require.NoError(t, err)
	defer func() { require.NoError(t, conn.Close()) }()
	verifier, err := packetreceipt.LoadVerifier("central", cert)
	require.NoError(t, err)
	for _, tc := range []struct{ registered, offered uint32 }{{0, 32}, {8, 32}, {32, 0}, {32, 8}, {32, 32}, {32, 16}} {
		t.Run(fmt.Sprintf("%d/%d", tc.registered, tc.offered), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			_, err := management.NewManagementServiceClient(conn).RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge", RawLinkTypeBits: tc.registered})
			require.NoError(t, err)
			stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
			require.NoError(t, err)
			id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: fmt.Sprintf("session-%d-%d", tc.registered, tc.offered), CaptureEpoch: "epoch", DestinationId: "central", AckScope: "receiver"}
			require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, RawLinkTypeBits: tc.offered}))
			ready, err := stream.Recv()
			if tc.offered == 16 {
				require.Equal(t, codes.InvalidArgument, status.Code(err))
				return
			}
			require.NoError(t, err)
			require.NoError(t, verifier.Verify(ready.Receipt, id, nil))
			expected, err := packetwire.NegotiateLinkTypeBits(tc.offered, tc.registered)
			require.NoError(t, err)
			require.Equal(t, packetwire.WireLinkTypeSelection(tc.offered, expected), ready.RawLinkTypeBits)
			before, err := central.packetCustody.store.Pending(8)
			require.NoError(t, err)
			batch := &data.PacketBatch{HunterId: "edge", ProducerSessionId: id.ProducerSessionId, CaptureEpoch: "epoch", Sequence: 1, Packets: []*data.CapturedPacket{{LinkType: 1, Data: []byte{1}}, {LinkType: 276, Data: []byte{2}}}}
			require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, Batch: batch}))
			receipt, err := stream.Recv()
			after, pendingErr := central.packetCustody.store.Pending(8)
			require.NoError(t, pendingErr)
			if expected == 8 {
				require.Equal(t, codes.FailedPrecondition, status.Code(err))
				require.Nil(t, receipt)
				require.Len(t, after, len(before))
			} else {
				require.NoError(t, err)
				require.NoError(t, verifier.Verify(receipt.Receipt, id, batch))
				require.Len(t, after, len(before)+1)
			}
		})
	}
}

func TestReliableRelayWidthRejectsReusedRegistrationGeneration(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, cert, key := pki.identity(t, "central")
	store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: "central", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxRecords: 16, MaxSessions: 4, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(store))
	central, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: cert, TLSKeyFile: key, TLSCAFile: pki.caFile, RelayOrigins: map[string][]string{"relay": {"edge"}}, PacketCustody: PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: "central", SigningCertificate: cert, SigningKey: key}})
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, central, pair, pki.pool)
	require.NoError(t, central.downstreamManager.Register("relay", "127.0.0.1:1", "wide", downstream.ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, RawLinkTypeBits: 32}))
	old := central.downstreamManager.Get("relay")
	pair, _, _ = pki.identity(t, "relay")
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool})))
	require.NoError(t, err)
	defer func() { require.NoError(t, conn.Close()) }()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
	require.NoError(t, err)
	id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "session", CaptureEpoch: "epoch", DestinationId: "central", AckScope: "receiver"}
	require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, RelayId: "relay", RawLinkTypeBits: 32}))
	ready, err := stream.Recv()
	require.NoError(t, err)
	require.EqualValues(t, 32, ready.RawLinkTypeBits)
	central.downstreamManager.Unregister("relay")
	require.NoError(t, central.downstreamManager.Register("relay", "127.0.0.1:1", "narrow", downstream.ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_PACKETS, RawLinkTypeBits: 8}))
	replacement := central.downstreamManager.Get("relay")
	require.NotSame(t, old, replacement)
	require.Equal(t, old.GetForwardingContract().PacketGeneration, replacement.GetForwardingContract().PacketGeneration)
	batch := &data.PacketBatch{HunterId: "edge", ProducerSessionId: "session", CaptureEpoch: "epoch", Sequence: 1, Packets: []*data.CapturedPacket{{LinkType: 276, Data: []byte{1}}}}
	require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, RelayId: "relay", Batch: batch}))
	receipt, err := stream.Recv()
	require.Nil(t, receipt)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	pending, err := central.packetCustody.store.Pending(1)
	require.NoError(t, err)
	require.Empty(t, pending)
}
