//go:build hunter || all

package forwarding

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/pacing"
	"github.com/endorses/lippycat/internal/pkg/hunter/packetforwarding"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

type admissionCustodyPeer struct {
	data.UnimplementedReliablePacketServiceServer
	signer       *packetreceipt.Signer
	losses       chan *data.ReliablePacketMessage
	batches      chan *data.PacketBatch
	releaseBatch <-chan struct{}
}

func (p *admissionCustodyPeer) StreamReliablePackets(stream data.ReliablePacketService_StreamReliablePacketsServer) error {
	for {
		message, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		reply := &data.ReliablePacketControl{ProtocolVersion: 1, Identity: message.Identity}
		switch {
		case message.Batch != nil:
			p.batches <- message.Batch
			select {
			case <-p.releaseBatch:
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
			digest, err := packetreceipt.BatchDigest(message.Batch)
			if err != nil {
				return err
			}
			reply.Receipt = &data.RawPacketReceipt{Identity: message.Identity, Sequence: message.Batch.Sequence, ContentSha256: digest}
		case len(message.Losses) > 0:
			reply.Receipt = &data.RawPacketReceipt{Identity: message.Identity, LossGeneration: message.LossGeneration, Losses: message.Losses}
			p.losses <- message
		default:
			reply.Control = &data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE}
		}
		if reply.Receipt != nil {
			if err := p.signer.Sign(reply.Receipt); err != nil {
				return err
			}
		}
		if err := stream.Send(reply); err != nil {
			return err
		}
	}
}

func admissionReceiptAuthority(t *testing.T) (*packetreceipt.Signer, *packetreceipt.Verifier) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	require.NoError(t, err)
	key, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "receipt.pem"), filepath.Join(dir, "receipt-key.pem")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
	signer, err := packetreceipt.LoadSigner("authority", certPath, keyPath)
	require.NoError(t, err)
	verifier, err := packetreceipt.LoadVerifier("authority", certPath)
	require.NoError(t, err)
	return signer, verifier
}

func TestDurableManagerCanceledAdmissionPreservesPacingAndCountsOnlyCustody(t *testing.T) {
	for _, flow := range []data.FlowControl{data.FlowControl_FLOW_PAUSE, data.FlowControl_FLOW_SLOW} {
		t.Run(flow.String(), func(t *testing.T) {
			signer, verifier := admissionReceiptAuthority(t)
			config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "edge", DestinationID: "central", AckScope: "central", Protection: "private", MaxRecords: 1, Policy: packetspool.DropNew}
			require.NoError(t, packetspool.Initialize(config))
			spool, err := packetspool.Open(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, spool.Close()) })
			_, err = spool.Enqueue(&data.PacketBatch{HunterId: "edge", Packets: []*data.CapturedPacket{{Data: []byte{1}}}})
			require.NoError(t, err)
			receiptGate := make(chan struct{})
			peer := &admissionCustodyPeer{signer: signer, losses: make(chan *data.ReliablePacketMessage, 1), batches: make(chan *data.PacketBatch, 1), releaseBatch: receiptGate}
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			server := grpc.NewServer()
			data.RegisterReliablePacketServiceServer(server, peer)
			served := make(chan error, 1)
			go func() { served <- server.Serve(listener) }()
			t.Cleanup(func() { server.Stop(); require.NoError(t, <-served) })
			conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, conn.Close()) })
			ctx, cancel := context.WithCancel(t.Context())
			stats := &flowStats{}
			counters, err := packetforwarding.NewDeliveryCountersWithForwarded(spool, stats.IncrementForwarded)
			require.NoError(t, err)
			stream, err := packetforwarding.OpenWithSourceAndCounters(ctx, conn, spool, verifier, pipeline.SourceLiveCapture, counters)
			require.NoError(t, err)
			require.NoError(t, stream.Send(&data.PacketBatch{}))
			_, err = stream.Recv()
			require.NoError(t, err)
			received := make(chan error, 1)
			go func() {
				for {
					if _, err := stream.Recv(); err != nil {
						received <- err
						return
					}
				}
			}()
			clock := manualclock.New()
			limiter := pacing.New(clock, time.Second)
			if flow == data.FlowControl_FLOW_SLOW {
				limiter.Admit()
				clock.Advance(10 * time.Millisecond)
			}
			initialRemaining := limiter.Remaining()
			waits := make(chan error, 8)
			manager := New(Config{BatchSize: 1, DeferAdmission: true, Clock: clock, AdmissionLimiter: limiter, DurableSendNext: func(ctx context.Context, _ data.DataService_StreamPacketsClient, wait func(context.Context) error) (uint64, error) {
				return stream.SendNext(ctx, func(child context.Context) error {
					err := wait(child)
					if err != nil {
						select {
						case waits <- err:
						default:
						}
					}
					return err
				}, 3*time.Second)
			}}, stats, nil, ctx, make(chan *pipeline.PacketBatch))
			t.Cleanup(func() {
				cancel()
				manager.Wait()
				select {
				case err := <-received:
					require.True(t, errors.Is(err, io.EOF) || status.Code(err) == codes.Canceled, "unexpected receipt-reader termination: %v", err)
				case <-time.After(3 * time.Second):
					t.Error("receipt reader did not join")
				}
			})
			manager.HandleFlowControl(&data.StreamControl{FlowControl: flow})
			manager.SetStream(stream)
			manager.ReleaseAdmission()
			for range 2 {
				select {
				case err := <-waits:
					require.ErrorIs(t, err, context.DeadlineExceeded)
				case <-time.After(3 * time.Second):
					t.Fatal("bounded admission did not yield back to retained sender")
				}
			}
			require.Equal(t, initialRemaining, limiter.Remaining(), "canceled waits cannot consume pacing admission")
			require.Zero(t, stats.forwarded.Load())
			require.Zero(t, stats.dropped.Load())
			result, err := spool.Enqueue(&data.PacketBatch{HunterId: "edge", Packets: []*data.CapturedPacket{{Data: []byte{2}}}})
			require.NoError(t, err)
			require.True(t, result.Dropped)
			select {
			case loss := <-peer.losses:
				require.Len(t, loss.Losses, 1)
			case <-time.After(3 * time.Second):
				t.Fatal("loss custody was blocked behind data admission")
			}
			require.Eventually(t, func() bool { coverage, err := spool.PendingLosses(); return err == nil && len(coverage.Ranges) == 0 }, time.Second, time.Millisecond)
			require.Equal(t, initialRemaining, limiter.Remaining(), "loss-only custody does not spend data pacing")
			require.Zero(t, stats.forwarded.Load(), "loss-only custody is not payload delivery")
			select {
			case <-peer.batches:
				t.Fatal("blocked admission sent payload")
			default:
			}
			manager.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_RESUME})
			select {
			case batch := <-peer.batches:
				require.EqualValues(t, 1, batch.Sequence)
			case <-time.After(3 * time.Second):
				t.Fatal("resume did not send retained payload")
			}
			require.Zero(t, stats.forwarded.Load(), "sending alone is not verified custody")
			require.Equal(t, 1, spool.Status().PendingRecords)
			close(receiptGate)
			require.Eventually(t, func() bool { return stats.forwarded.Load() == 1 }, time.Second, time.Millisecond)
			require.Zero(t, spool.Status().PendingRecords)
			require.Equal(t, time.Second, limiter.Remaining(), "only actual payload admission updates shared pacing")
		})
	}
}
