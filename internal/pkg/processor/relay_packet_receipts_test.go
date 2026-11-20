//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

func TestRelayNetworkReceiptDoesNotRefreshOriginOrReplacementHunter(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", RelayOrigins: map[string][]string{"relay.test": {"edge-a"}}})
	require.NoError(t, err)
	require.NoError(t, p.downstreamManager.Register("relay.test", "127.0.0.1:1", "test"))
	_, _, err = p.hunterManager.Register("edge-a", "direct-origin", nil, nil)
	require.NoError(t, err)
	before := p.hunterManager.GetAll("edge-a")[0]
	out := p.subscriberManager.Add("receipt-origin-observer")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stream, err := data.NewRelayDataServiceClient(relayTestConnection(t, p, "relay.test")).StreamRelayPackets(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&data.RelayPacketMessage{RelayId: "relay.test", ProtocolVersion: 1}))
	_, err = stream.Recv()
	require.NoError(t, err)
	var accepted *data.PacketBatch
	for index, timestamp := range []int64{1 << 62, -1 << 62, 0} {
		if index == 1 {
			_, _, err = p.hunterManager.Register("edge-a", "replacement-origin", nil, nil)
			require.NoError(t, err)
			before = p.hunterManager.GetAll("edge-a")[0]
		}
		batch := &data.PacketBatch{HunterId: "edge-a", ProducerSessionId: "historical-origin-session", CaptureEpoch: "historical-origin-capture", Sequence: uint64(index + 1), TimestampNs: timestamp, Packets: []*data.CapturedPacket{{Data: make([]byte, 64), CaptureLength: 64, OriginalLength: 64, LinkType: 1, InterfaceName: "eth0", TimestampNs: timestamp}}}
		require.NoError(t, stream.Send(&data.RelayPacketMessage{RelayId: "relay.test", ProtocolVersion: 1, Batch: batch}))
		ack, err := stream.Recv()
		require.NoError(t, err)
		require.Equal(t, batch.Sequence, ack.AckSequence)
		select {
		case accepted = <-out:
			require.Equal(t, "edge-a", accepted.HunterId)
			require.Equal(t, batch.ProducerSessionId, accepted.ProducerSessionId)
			require.Equal(t, batch.CaptureEpoch, accepted.CaptureEpoch)
			require.Equal(t, timestamp, accepted.TimestampNs)
			require.Equal(t, batch.Packets[0].Data, accepted.Packets[0].Data)
		case <-ctx.Done():
			t.Fatal("accepted relayed packet did not reach subscriber")
		}
		require.Equal(t, before, p.hunterManager.GetAll("edge-a")[0], "authenticated relay contact cannot refresh a local origin registration, including its replacement")
	}
	require.EqualValues(t, 3, p.packetsReceived.Load(), "ordinary accepted processing products keep their existing units")
	// A valid empty batch is still immediate relay contact, never an origin
	// heartbeat or a fabricated accepted packet product.
	require.NoError(t, stream.Send(&data.RelayPacketMessage{RelayId: "relay.test", ProtocolVersion: 1, Batch: &data.PacketBatch{HunterId: "edge-a", Sequence: 4}}))
	ack, err := stream.Recv()
	require.NoError(t, err)
	require.EqualValues(t, 4, ack.AckSequence)
	require.EqualValues(t, 3, p.packetsReceived.Load())
	require.Equal(t, before, p.hunterManager.GetAll("edge-a")[0])
	// Reprocessing an accepted origin-labelled product has no network owner.
	// Capture provenance remains useful for analysis without granting contact.
	replayed, err := source.FromProtoBatchE(proto.Clone(accepted).(*data.PacketBatch))
	require.NoError(t, err)
	p.processBatch(replayed)
	require.Equal(t, before, p.hunterManager.GetAll("edge-a")[0])
	require.NoError(t, stream.CloseSend())
}

func TestReliableRelayReceiptRefreshesImmediatePeerWithoutOriginAuthority(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, certificate, key := pki.identity(t, "central")
	store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: "central", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxRecords: 16, MaxSessions: 4, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(store))
	p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: certificate, TLSKeyFile: key, TLSCAFile: pki.caFile, RelayOrigins: map[string][]string{"relay.test": {"edge-a"}}, PacketCustody: PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: "central", SigningCertificate: certificate, SigningKey: key}})
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, p, pair, pki.pool)
	require.NoError(t, p.downstreamManager.Register("relay.test", "127.0.0.1:1", "test"))
	_, _, err = p.hunterManager.Register("edge-a", "direct-origin", nil, nil)
	require.NoError(t, err)
	origin := p.hunterManager.GetAll("edge-a")[0]
	relay := p.downstreamManager.Get("relay.test")
	relayContract, ok := p.downstreamManager.AdmitPacketStream("relay.test")
	require.True(t, ok)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	clientPair, _, _ := pki.identity(t, "relay.test")
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{clientPair}, RootCAs: pki.pool})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
	require.NoError(t, err)
	id := &data.RawPacketIdentity{SourceId: "edge-a", ProducerSessionId: "retained-origin-session", CaptureEpoch: "retained-origin-capture", DestinationId: "central", AckScope: "central"}
	verifier, err := packetreceipt.LoadVerifier("central", certificate)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, RelayId: "relay.test"}))
	ready, err := stream.Recv()
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(ready.Receipt, id, nil))
	batch := &data.PacketBatch{HunterId: id.SourceId, ProducerSessionId: id.ProducerSessionId, CaptureEpoch: id.CaptureEpoch, Sequence: 1, TimestampNs: time.Unix(100, 0).UnixNano(), Packets: []*data.CapturedPacket{{Data: make([]byte, 64), CaptureLength: 64, OriginalLength: 64, LinkType: 1, InterfaceName: "eth0", TimestampNs: time.Unix(100, 0).UnixNano()}}}
	var expected []*data.PacketBatch
	for _, step := range []string{"accepted", "duplicate", "replacement duplicate", "replacement accepted"} {
		if step == "replacement duplicate" {
			_, _, err = p.hunterManager.Register(id.SourceId, "replacement-origin", nil, nil)
			require.NoError(t, err)
			origin = p.hunterManager.GetAll(id.SourceId)[0]
		}
		if step == "replacement accepted" {
			batch = proto.Clone(batch).(*data.PacketBatch)
			batch.Sequence = 2
			batch.TimestampNs++
			batch.Packets[0].TimestampNs++
		}
		if step == "accepted" || step == "replacement accepted" {
			expected = append(expected, proto.Clone(batch).(*data.PacketBatch))
		}
		// Seed an old contact under the same registration lock used by ingress.
		// Every accepted wire cycle must replace it, including a duplicate that
		// creates no second custody product. No timing threshold is involved.
		require.NoError(t, p.downstreamManager.WithPacketStreamRegistration(ctx, "relay.test", relayContract, func() error {
			relay.LastSeen = time.Unix(1, 0)
			return nil
		}))
		receivedAfter := time.Now()
		require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, RelayId: "relay.test", Batch: batch}))
		response, err := stream.Recv()
		require.NoError(t, err, step)
		require.NoError(t, verifier.Verify(response.Receipt, id, batch), step)
		require.NoError(t, p.downstreamManager.WithPacketStreamRegistration(ctx, "relay.test", relayContract, func() error {
			require.False(t, relay.LastSeen.Before(receivedAfter), step)
			require.False(t, relay.TopologyStreamActive, "packet contact cannot manufacture topology-stream health")
			return nil
		}))
		require.Equal(t, origin, p.hunterManager.GetAll(id.SourceId)[0], step)
		pending, err := p.packetCustody.store.Pending(16)
		require.NoError(t, err)
		require.Len(t, pending, len(expected), step)
		for index, product := range pending {
			require.True(t, proto.Equal(id, product.Identity), step)
			require.True(t, proto.Equal(expected[index], product.Batch), "retained bytes, capture times, sequence and origin identity must remain unchanged: "+step)
		}
		require.Equal(t, len(expected), p.packetCustody.store.Stats().HistoryRecords, step)
		require.Zero(t, p.packetsReceived.Load(), "receipt and duplicate acceptance do not run the stopped custody consumer")
	}
	require.EqualValues(t, 2, p.packetCustody.duplicates.Load())
	require.NoError(t, stream.CloseSend())
}
