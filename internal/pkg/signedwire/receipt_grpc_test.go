package signedwire_test

import (
	"context"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

type rawReceiptPeer struct {
	data.UnimplementedReliablePacketServiceServer
	control *data.ReliablePacketControl
}

func (p *rawReceiptPeer) StreamReliablePackets(stream data.ReliablePacketService_StreamReliablePacketsServer) error {
	return stream.Send(p.control)
}

func TestRawReceiptStreamAliasesCannotAdvanceActualSpoolCustody(t *testing.T) {
	for _, aliasKind := range []string{"receipt_wrapper", "receipt_sequence"} {
		t.Run(aliasKind, func(t *testing.T) {
			config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private, Clock: func() time.Time { return time.Unix(1000, 0) }}
			require.NoError(t, packetspool.Initialize(config))
			spool, err := packetspool.Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			accepted, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("original packet"), TimestampNs: 1}}})
			require.NoError(t, err)
			require.True(t, accepted.Stored)
			identity := spool.Identity()
			id := &data.RawPacketIdentity{SourceId: identity.SourceID, ProducerSessionId: identity.SessionID, CaptureEpoch: identity.CaptureEpoch, DestinationId: identity.DestinationID, AckScope: identity.AckScope}
			cfg, _ := policyfixture.Config(t)
			signer, err := packetreceipt.LoadSigner("central", cfg.TrustedCertFile, cfg.SigningKeyFile)
			require.NoError(t, err)
			verifier, err := packetreceipt.LoadVerifier("central", cfg.TrustedCertFile)
			require.NoError(t, err)
			digest, err := packetreceipt.BatchDigest(accepted.Batch)
			require.NoError(t, err)
			receipt := &data.RawPacketReceipt{Identity: id, Sequence: accepted.Sequence, ContentSha256: digest}
			require.NoError(t, signer.Sign(receipt))
			control := &data.ReliablePacketControl{Receipt: receipt}
			malformed, err := proto.Marshal(control)
			require.NoError(t, err)
			if aliasKind == "receipt_wrapper" {
				malformed = append(malformed, protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), nil)...)
			} else {
				child, err := proto.Marshal(receipt)
				require.NoError(t, err)
				child = append(child, protowire.AppendVarint(protowire.AppendTag(nil, 3, protowire.VarintType), receipt.Sequence)...)
				malformed = protowire.AppendBytes(protowire.AppendTag(nil, 4, protowire.BytesType), child)
			}
			typed := new(data.ReliablePacketControl)
			require.NoError(t, proto.Unmarshal(malformed, typed))
			require.NoError(t, verifier.Verify(typed.Receipt, id, accepted.Batch), "previously valid signature survives this wire alias")
			var corrupt atomic.Bool
			corrupt.Store(true)
			raw := &injectedCodec{base: encoding.GetCodecV2("proto"), replace: func(v any) []byte {
				if _, ok := v.(*data.ReliablePacketControl); ok && corrupt.Load() {
					return malformed
				}
				return nil
			}}
			listener := bufconn.Listen(1 << 20)
			server := grpc.NewServer(grpc.ForceServerCodecV2(raw))
			data.RegisterReliablePacketServiceServer(server, &rawReceiptPeer{control: control})
			exited := make(chan error, 1)
			go func() { exited <- server.Serve(listener) }()
			t.Cleanup(func() { server.Stop(); require.NoError(t, <-exited) })
			conn, err := grpc.NewClient("passthrough:///receipt-alias", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }), signedwire.ClientOption())
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, conn.Close()) })
			client := data.NewReliablePacketServiceClient(conn)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			before := spool.Status()
			retirementCalls := 0
			consume := func() error {
				stream, err := client.StreamReliablePackets(ctx)
				if err != nil {
					return err
				}
				reply, err := stream.Recv()
				if err != nil {
					return err
				}
				if err := verifier.Verify(reply.Receipt, id, accepted.Batch); err != nil {
					return err
				}
				retirementCalls++
				return spool.Ack(id.SourceId, id.ProducerSessionId, id.DestinationId, id.AckScope, reply.Receipt.Sequence)
			}
			require.Error(t, consume())
			require.Zero(t, retirementCalls)
			require.True(t, spool.Contains(accepted.Sequence))
			require.Equal(t, before, spool.Status())
			// The exact original canonical receipt can still retire the unchanged batch.
			corrupt.Store(false)
			require.NoError(t, consume())
			require.Equal(t, 1, retirementCalls)
			require.False(t, spool.Contains(accepted.Sequence))
		})
	}
}
