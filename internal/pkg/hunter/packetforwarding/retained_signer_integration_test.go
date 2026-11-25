//go:build hunter || all

package packetforwarding

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	policyfixture "github.com/endorses/lippycat/internal/pkg/filterpolicy/testutil"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/signedwire"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

type retainedReceiptCodec struct {
	encoding.CodecV2
	mode string
}

func (c retainedReceiptCodec) Marshal(value any) (mem.BufferSlice, error) {
	control, ok := value.(*data.ReliablePacketControl)
	if !ok || control.Receipt == nil || control.Receipt.Sequence == 0 || c.mode != "ambiguous-receipt" {
		return c.CodecV2.Marshal(value)
	}
	// The duplicate sequence merges to the exact same typed, validly signed
	// receipt. Only the production pre-decode wire validator can reject it.
	receipt, err := proto.Marshal(control.Receipt)
	if err != nil {
		return nil, err
	}
	receipt = protowire.AppendVarint(protowire.AppendTag(receipt, 3, protowire.VarintType), control.Receipt.Sequence)
	outer := proto.Clone(control).(*data.ReliablePacketControl)
	outer.Receipt = nil
	raw, err := proto.Marshal(outer)
	if err != nil {
		return nil, err
	}
	raw = protowire.AppendBytes(protowire.AppendTag(raw, 4, protowire.BytesType), receipt)
	return mem.BufferSlice{mem.SliceBuffer(raw)}, nil
}

type retainedSignerPeer struct {
	data.UnimplementedReliablePacketServiceServer
	store     *packetreceipt.Store
	signer    *packetreceipt.Signer
	oldSigner *packetreceipt.Signer
	newKey    crypto.Signer
	mode      string
	transport chan tls.ConnectionState
}

func (p *retainedSignerPeer) StreamReliablePackets(stream data.ReliablePacketService_StreamReliablePacketsServer) error {
	remote, ok := peer.FromContext(stream.Context())
	if !ok {
		return fmt.Errorf("missing transport peer")
	}
	auth, ok := remote.AuthInfo.(credentials.TLSInfo)
	if !ok || len(auth.State.VerifiedChains) == 0 {
		return fmt.Errorf("unverified transport peer")
	}
	p.transport <- auth.State
	open, err := stream.Recv()
	if err != nil {
		return err
	}
	ready := &data.RawPacketReceipt{Identity: open.Identity}
	if err := p.signer.Sign(ready); err != nil {
		return err
	}
	if err := stream.Send(&data.ReliablePacketControl{ProtocolVersion: 1, Identity: open.Identity, Receipt: ready, RawLinkTypeBits: 32, PacketViewProfile: 1}); err != nil {
		return err
	}
	message, err := stream.Recv()
	if err != nil {
		return err
	}
	receipt, _, err := p.store.Accept(message)
	if err != nil {
		return err
	}
	signer := p.signer
	if p.mode == "old-receipt-key" {
		signer = p.oldSigner
	}
	if err := signer.Sign(receipt); err != nil {
		return err
	}
	control := &data.ReliablePacketControl{ProtocolVersion: 1, Identity: open.Identity, Receipt: receipt}
	switch p.mode {
	case "future-control":
		control.ProtocolVersion = 2
	case "future-receipt":
		receipt.ProtocolVersion = 2
		if err := p.signReceiptInput(receipt, "lippycat/raw-packet-receipt/v1\x00"); err != nil {
			return err
		}
	case "different-signing-prefix":
		if err := p.signReceiptInput(receipt, "lippycat/raw-packet-receipt/v2\x00"); err != nil {
			return err
		}
	case "ordinary-ack":
		control.Receipt = nil
		control.Control = &data.StreamControl{AckSequence: message.Batch.Sequence}
	}
	return stream.Send(control)
}

func (p *retainedSignerPeer) signReceiptInput(receipt *data.RawPacketReceipt, prefix string) error {
	unsigned := proto.Clone(receipt).(*data.RawPacketReceipt)
	unsigned.Signature = nil
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(unsigned)
	if err != nil {
		return err
	}
	// Assemble the intentionally incompatible input independently. The future
	// receipt has a genuine signature from the pinned key, so version refusal
	// cannot pass only because changing the version broke the old signature.
	input := append([]byte(prefix), encoded...)
	receipt.Signature, err = p.newKey.Sign(rand.Reader, input, crypto.Hash(0))
	return err
}

func retainedTransportIdentity(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"transport.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	require.NoError(t, err)
	parsed, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}, roots
}

func retainedSignerConnection(t *testing.T, pair tls.Certificate, roots *x509.CertPool, service *retainedSignerPeer) *grpc.ClientConn {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert})), grpc.ForceServerCodecV2(retainedReceiptCodec{CodecV2: signedwire.Codec(), mode: service.mode}))
	data.RegisterReliablePacketServiceServer(server, service)
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); require.NoError(t, <-done) })
	conn, err := grpc.NewClient(listener.Addr().String(), signedwire.ClientOption(), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: roots})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	return conn
}

func retainedSpoolFiles(t *testing.T, directory string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(directory)
	require.NoError(t, err)
	files := make(map[string][]byte, len(entries))
	for _, entry := range entries {
		content, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		require.NoError(t, err)
		files[entry.Name()] = content
	}
	return files
}

func TestRecoveredRawCustodyRequiresExplicitReceiptPinAndCanonicalControl(t *testing.T) {
	oldConfig, _ := policyfixture.Config(t)
	newConfig, newKey := policyfixture.Config(t)
	oldSigner, err := packetreceipt.LoadSigner("central", oldConfig.TrustedCertFile, oldConfig.SigningKeyFile)
	require.NoError(t, err)
	newSigner, err := packetreceipt.LoadSigner("central", newConfig.TrustedCertFile, newConfig.SigningKeyFile)
	require.NoError(t, err)
	oldPin, err := packetreceipt.LoadVerifier("central", oldConfig.TrustedCertFile)
	require.NoError(t, err)
	newPin, err := packetreceipt.LoadVerifier("central", newConfig.TrustedCertFile)
	require.NoError(t, err)
	pair, roots := retainedTransportIdentity(t)
	spoolConfig := packetspool.Config{Directory: filepath.Join(t.TempDir(), "sender"), SourceID: "hunter", DestinationID: "central", AckScope: packetspool.Central, Protection: packetspool.Private, Clock: func() time.Time { return time.Unix(1700000000, 0) }}
	require.NoError(t, packetspool.Initialize(spoolConfig))
	spool, err := packetspool.Open(spoolConfig)
	require.NoError(t, err)
	t.Cleanup(func() {
		if spool != nil {
			require.NoError(t, spool.Close())
		}
	})
	accepted, err := spool.Enqueue(&data.PacketBatch{Packets: []*data.CapturedPacket{{Data: []byte("unchanged retained packet"), LinkType: 1, TimestampNs: 123}}})
	require.NoError(t, err)
	identity := spool.Identity()
	original, err := proto.MarshalOptions{Deterministic: true}.Marshal(accepted.Batch)
	require.NoError(t, err)
	require.NoError(t, spool.Close())
	spool, err = packetspool.Open(spoolConfig)
	require.NoError(t, err)
	require.Equal(t, identity, spool.Identity())
	custodyConfig := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "receiver"), DestinationID: "central", Protection: packetspool.Private, MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxRecords: 4, MaxSessions: 1, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(custodyConfig))
	custody, err := packetreceipt.Open(custodyConfig)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, custody.Close()) })

	for _, mode := range []string{"unchanged-pin", "old-receipt-key", "future-control", "future-receipt", "different-signing-prefix", "ambiguous-receipt", "ordinary-ack", "explicit-new-pin"} {
		t.Run(mode, func(t *testing.T) {
			service := &retainedSignerPeer{store: custody, signer: newSigner, oldSigner: oldSigner, newKey: newKey, mode: mode, transport: make(chan tls.ConnectionState, 1)}
			conn := retainedSignerConnection(t, pair, roots, service)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			pin := newPin
			if mode == "unchanged-pin" {
				pin = oldPin
			}
			stream, err := OpenWithSource(ctx, conn, spool, pin, pipeline.SourceLiveCapture)
			require.NoError(t, err)
			defer func() {
				cancel()
				require.NoError(t, stream.CloseSend())
				// This test owns Send and Recv synchronously; both calls have
				// returned before the exact transport's local retirement.
				stream.RetireAfterJoin()
			}()
			before := spool.Status()
			files := retainedSpoolFiles(t, spoolConfig.Directory)
			require.NoError(t, stream.Send(&data.PacketBatch{}))
			_, err = stream.Recv()
			var transport tls.ConnectionState
			select {
			case transport = <-service.transport:
			case <-ctx.Done():
				t.Fatal("verified transport did not reach the receipt service", ctx.Err())
			}
			require.Equal(t, uint16(tls.VersionTLS13), transport.Version)
			require.NotEmpty(t, transport.VerifiedChains)
			if mode == "unchanged-pin" {
				require.Error(t, err, "transport trust cannot replace the configured receipt pin")
				require.False(t, stream.ready)
				pending, err := custody.Pending(1)
				require.NoError(t, err)
				require.Empty(t, pending, "a refused readiness cannot admit a payload")
			} else {
				require.NoError(t, err)
				batches, err := spool.BatchesAfter(0, 1)
				require.NoError(t, err)
				require.Len(t, batches, 1)
				replayed, err := proto.MarshalOptions{Deterministic: true}.Marshal(batches[0])
				require.NoError(t, err)
				require.Equal(t, original, replayed)
				require.NoError(t, stream.Send(batches[0]))
				_, err = stream.Recv()
				pending, pendingErr := custody.Pending(2)
				require.NoError(t, pendingErr)
				require.Len(t, pending, 1, "retries share the same receiver custody identity")
				require.True(t, proto.Equal(batches[0], pending[0].Batch))
				if mode == "explicit-new-pin" {
					require.NoError(t, err)
					require.Zero(t, spool.Status().PendingRecords)
					require.Equal(t, accepted.Sequence, spool.Status().AckedSequence)
					return
				}
				require.Error(t, err)
				require.NotNil(t, stream.expected)
			}
			require.Equal(t, before, spool.Status())
			require.Equal(t, files, retainedSpoolFiles(t, spoolConfig.Directory), "refusal cannot rewrite or retire durable sender state")
			require.True(t, spool.Contains(accepted.Sequence))
		})
	}
	require.NoError(t, spool.Close())
	spool, err = packetspool.Open(spoolConfig)
	require.NoError(t, err)
	require.Equal(t, identity, spool.Identity())
	require.Zero(t, spool.Status().PendingRecords)
	require.Equal(t, accepted.Sequence, spool.Status().AckedSequence, "only the accepted signed canonical receipt survives restart as progress")
}
