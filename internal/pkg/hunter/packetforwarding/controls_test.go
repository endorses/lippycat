//go:build hunter || all

package packetforwarding

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type rawControlStream struct {
	grpc.ClientStream
	control *data.ReliablePacketControl
}

func (s *rawControlStream) Send(*data.ReliablePacketMessage) error { return nil }

func (s *rawControlStream) Recv() (*data.ReliablePacketControl, error) { return s.control, nil }

func rawAuthority(t *testing.T) (*packetreceipt.Signer, *packetreceipt.Verifier) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	require.NoError(t, err)
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	key, err := x509.MarshalPKCS8PrivateKey(private)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600))
	signer, err := packetreceipt.LoadSigner("authority", certPath, keyPath)
	require.NoError(t, err)
	verifier, err := packetreceipt.LoadVerifier("authority", certPath)
	require.NoError(t, err)
	return signer, verifier
}

func TestRawInitialControlOnlyReadiness(t *testing.T) {
	id := &data.RawPacketIdentity{SourceId: "hunter", ProducerSessionId: "session", CaptureEpoch: "epoch", DestinationId: "central", AckScope: "central"}
	wire := &rawControlStream{control: &data.ReliablePacketControl{ProtocolVersion: 1, Identity: id, Control: &data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE}}}
	s := &Stream{ReliablePacketService_StreamReliablePacketsClient: wire, identity: id}
	ctrl, err := s.Recv()
	require.NoError(t, err)
	require.True(t, s.ready)
	require.Equal(t, data.FlowControl_FLOW_PAUSE, ctrl.FlowControl)
	// No receipt means no custody or ACK mutation.
	require.Zero(t, s.acked)
	wire.control.Control = &data.StreamControl{FlowControl: data.FlowControl(99)}
	_, err = s.Recv()
	require.Error(t, err)
	require.Equal(t, data.FlowControl_FLOW_PAUSE, s.flow)
}

func TestRawPresenceVariantsAndWholeEnvelopeValidation(t *testing.T) {
	signer, verifier := rawAuthority(t)
	config := packetspool.Config{Directory: filepath.Join(t.TempDir(), "spool"), SourceID: "hunter", DestinationID: "central", AckScope: "central", Protection: "private"}
	now := time.Now()
	config.Clock = func() time.Time { return now }
	require.NoError(t, packetspool.Initialize(config))
	spool, err := packetspool.Open(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, spool.Close()) })
	_, err = spool.Enqueue(&data.PacketBatch{HunterId: "hunter", Packets: []*data.CapturedPacket{{Data: []byte{1}}}})
	require.NoError(t, err)
	id := spool.Identity()
	identity := &data.RawPacketIdentity{SourceId: id.SourceID, ProducerSessionId: id.SessionID, CaptureEpoch: id.CaptureEpoch, DestinationId: id.DestinationID, AckScope: id.AckScope}
	wire := &rawControlStream{}
	s := &Stream{ReliablePacketService_StreamReliablePacketsClient: wire, spool: spool, identity: identity, verifier: verifier, changed: make(chan struct{}, 1)}
	ready := &data.RawPacketReceipt{Identity: identity}
	require.NoError(t, signer.Sign(ready))
	// Receipt-only readiness is compatible with the signed readiness contract.
	wire.control = &data.ReliablePacketControl{ProtocolVersion: 1, Identity: identity, Receipt: ready}
	_, err = s.Recv()
	require.NoError(t, err)
	require.True(t, s.ready)
	wire.control = &data.ReliablePacketControl{ProtocolVersion: 1, Identity: identity, Control: &data.StreamControl{FlowControl: data.FlowControl_FLOW_PAUSE}}
	_, err = s.Recv()
	require.NoError(t, err)
	require.Equal(t, data.FlowControl_FLOW_PAUSE, s.flow)
	batches, err := spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	batch := batches[0]
	s.expected = proto.Clone(batch).(*data.PacketBatch)
	digest, err := packetreceipt.BatchDigest(batch)
	require.NoError(t, err)
	receipt := &data.RawPacketReceipt{Identity: identity, Sequence: batch.Sequence, ContentSha256: digest}
	require.NoError(t, signer.Sign(receipt))
	for name, mutate := range map[string]func(*data.ReliablePacketControl){
		"error":                  func(c *data.ReliablePacketControl) { c.Control.Error = "rejected" },
		"flow":                   func(c *data.ReliablePacketControl) { c.Control.FlowControl = data.FlowControl(99) },
		"ack":                    func(c *data.ReliablePacketControl) { c.Control.AckSequence = batch.Sequence + 1 },
		"version":                func(c *data.ReliablePacketControl) { c.ProtocolVersion++ },
		"identity":               func(c *data.ReliablePacketControl) { c.Identity.DestinationId = "other" },
		"evidence renegotiation": func(c *data.ReliablePacketControl) { c.LearnedEvidenceVersions = []uint32{1} },
	} {
		t.Run(name, func(t *testing.T) {
			wire.control = &data.ReliablePacketControl{ProtocolVersion: 1, Identity: proto.Clone(identity).(*data.RawPacketIdentity), Receipt: receipt, Control: &data.StreamControl{AckSequence: batch.Sequence, FlowControl: data.FlowControl_FLOW_RESUME}}
			mutate(wire.control)
			_, err := s.Recv()
			require.Error(t, err)
			require.Equal(t, 1, spool.Status().PendingRecords)
			require.Zero(t, s.acked)
			require.NotNil(t, s.expected)
			require.Equal(t, data.FlowControl_FLOW_PAUSE, s.flow)
		})
	}
	// Receipt-only does not inject a default CONTINUE into an existing PAUSE.
	wire.control = &data.ReliablePacketControl{ProtocolVersion: 1, Identity: identity, Receipt: receipt}
	ctrl, err := s.Recv()
	require.NoError(t, err)
	require.Equal(t, data.FlowControl_FLOW_PAUSE, ctrl.FlowControl)
	require.Zero(t, spool.Status().PendingRecords)
	// An exact replay of the committed signed receipt is harmless, including
	// while a later batch is outstanding. It must not retire that later batch.
	_, err = spool.Enqueue(&data.PacketBatch{HunterId: "hunter", Packets: []*data.CapturedPacket{{Data: []byte{2}}}})
	require.NoError(t, err)
	later, err := spool.BatchesAfter(0, 1)
	require.NoError(t, err)
	s.expected = proto.Clone(later[0]).(*data.PacketBatch)
	committed := spool.Status()
	_, err = s.Recv()
	require.NoError(t, err)
	require.Equal(t, committed, spool.Status())
	require.True(t, proto.Equal(later[0], s.expected), "duplicate receipt must preserve the outstanding packet contents")
	require.Equal(t, batch.Sequence, s.acked)
	// Invalid controls remain invalid even when the receipt is already known.
	wire.control.Control = &data.StreamControl{FlowControl: data.FlowControl(99)}
	_, err = s.Recv()
	require.Error(t, err)
	require.Equal(t, committed, spool.Status())
	require.Equal(t, data.FlowControl_FLOW_PAUSE, s.flow)
	// A changed signature is not the authenticated duplicate cached locally.
	wire.control.Control = nil
	wire.control.Receipt = proto.Clone(receipt).(*data.RawPacketReceipt)
	wire.control.Receipt.Signature[0] ^= 1
	_, err = s.Recv()
	require.Error(t, err)
	require.Equal(t, committed, spool.Status())
	// An unsigned ordinary ACK cannot make progress even after a valid receipt.
	wire.control = &data.ReliablePacketControl{ProtocolVersion: 1, Identity: identity, Control: &data.StreamControl{AckSequence: batch.Sequence}}
	_, err = s.Recv()
	require.Error(t, err)
}
