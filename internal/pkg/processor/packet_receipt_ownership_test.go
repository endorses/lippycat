//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"io"
	"math"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func receiptOwnershipBatch(source string, sequence uint64) *data.PacketBatch {
	return &data.PacketBatch{HunterId: source, Sequence: sequence, TimestampNs: math.MaxInt64,
		Packets: []*data.CapturedPacket{{Data: make([]byte, 64), CaptureLength: 64, OriginalLength: 64, LinkType: 1, TimestampNs: time.Now().UnixNano()}},
		Stats:   &data.BatchStats{TotalCaptured: 999, FilteredMatched: 888, Dropped: 777, CounterEpoch: "sender-asserted"}}
}

func TestDirectPacketReceiptUsesIngressProductsAndExactRegistration(t *testing.T) {
	newProcessor := func(t *testing.T) *Processor {
		t.Helper()
		p, err := newTestProcessor(t, Config{ProcessorID: "receipt-central", ListenAddr: "127.0.0.1:0"})
		require.NoError(t, err)
		registerPacketHunter(t, p, "edge")
		return p
	}
	t.Run("accepted products are not reported cumulative counters", func(t *testing.T) {
		p := newProcessor(t)
		stream := &mockStreamPacketsServer{ctx: t.Context(), recvBatches: []*data.PacketBatch{receiptOwnershipBatch("edge", 1)}}
		before := time.Now().UnixNano()
		require.ErrorIs(t, p.StreamPackets(stream), io.EOF)
		h := p.hunterManager.GetAll("edge")[0]
		require.EqualValues(t, 1, h.PacketsReceived)
		require.GreaterOrEqual(t, h.LastHeartbeat, before)
		require.Less(t, h.LastHeartbeat, int64(math.MaxInt64), "sender wall time is not receive freshness")
		require.False(t, h.StatsReported)
		require.Zero(t, h.PacketsCaptured)
		require.Empty(t, h.CounterEpoch)
	})
	t.Run("canceled before receipt cannot publish or process", func(t *testing.T) {
		p := newProcessor(t)
		before := p.hunterManager.GetAll("edge")[0]
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		stream := &mockStreamPacketsServer{ctx: ctx, recvBatches: []*data.PacketBatch{receiptOwnershipBatch("edge", 1)}}
		require.Equal(t, codes.Canceled, status.Code(p.StreamPackets(stream)))
		require.Equal(t, before, p.hunterManager.GetAll("edge")[0])
		require.Zero(t, p.packetsReceived.Load())
	})
	t.Run("old stream cannot update a successor", func(t *testing.T) {
		p := newProcessor(t)
		stream := &mockStreamPacketsServer{ctx: t.Context(), recvBatches: []*data.PacketBatch{receiptOwnershipBatch("edge", 1), receiptOwnershipBatch("edge", 2)}}
		var assertSuccessor func()
		stream.onSend = func() {
			stream.onSend = nil
			require.EqualValues(t, 1, p.hunterManager.GetAll("edge")[0].PacketsReceived)
			registerPacketHunter(t, p, "edge")
			before := p.hunterManager.GetAll("edge")[0]
			assertSuccessor = func() { require.Equal(t, before, p.hunterManager.GetAll("edge")[0]) }
		}
		require.Equal(t, codes.FailedPrecondition, status.Code(p.StreamPackets(stream)))
		require.NotNil(t, assertSuccessor)
		assertSuccessor()
	})
	t.Run("unsupported packet does not advance receipt", func(t *testing.T) {
		p := newProcessor(t)
		before := p.hunterManager.GetAll("edge")[0]
		batch := receiptOwnershipBatch("edge", 1)
		batch.Packets[0].LinkType = math.MaxUint32
		stream := &mockStreamPacketsServer{ctx: t.Context(), recvBatches: []*data.PacketBatch{batch}}
		require.Equal(t, codes.FailedPrecondition, status.Code(p.StreamPackets(stream)))
		require.Equal(t, before, p.hunterManager.GetAll("edge")[0])
		require.Zero(t, p.packetsReceived.Load())
	})
}

func TestReliablePacketReceiptPrecedesLocalProcessingAndDoesNotFollowReplay(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, certificate, key := pki.identity(t, "central")
	store := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: "central", Protection: "private", MaxBytes: 1 << 20, MaxRecordBytes: 4096, MaxRecords: 1, MaxSessions: 4, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(store))
	p, err := newTestProcessor(t, Config{ProcessorID: "central", ListenAddr: "127.0.0.1:0", TLSEnabled: true, TLSClientAuth: true, TLSCertFile: certificate, TLSKeyFile: key, TLSCAFile: pki.caFile,
		PacketCustody: PacketCustodyConfig{Enabled: true, Store: store, AuthorityID: "central", SigningCertificate: certificate, SigningKey: key}})
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, p, pair, pki.pool)
	pair, _, _ = pki.identity(t, "edge")
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	client := management.NewManagementServiceClient(conn)
	register := func() {
		t.Helper()
		response, err := client.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "edge"})
		require.NoError(t, err)
		require.True(t, response.Accepted)
	}
	register()
	id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "receipt-session", CaptureEpoch: "receipt-capture", DestinationId: "central", AckScope: "receiver"}
	stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
	require.NoError(t, err)
	require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id}))
	_, err = stream.Recv()
	require.NoError(t, err)
	batch := receiptOwnershipBatch("edge", 1)
	batch.ProducerSessionId, batch.CaptureEpoch = id.ProducerSessionId, id.CaptureEpoch
	verifier, err := packetreceipt.LoadVerifier("central", certificate)
	require.NoError(t, err)
	send := func(batch *data.PacketBatch) *data.ReliablePacketControl {
		t.Helper()
		require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, Batch: batch}))
		response, err := stream.Recv()
		require.NoError(t, err)
		require.NoError(t, verifier.Verify(response.Receipt, id, batch))
		return response
	}
	send(batch)
	require.EqualValues(t, 1, p.hunterManager.GetAll("edge")[0].PacketsReceived)
	require.Zero(t, p.packetsReceived.Load(), "the local custody consumer has not started")
	pending, err := p.packetCustody.store.Pending(2)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	beforeDuplicate := time.Now().UnixNano()
	send(batch)
	h := p.hunterManager.GetAll("edge")[0]
	require.EqualValues(t, 1, h.PacketsReceived, "duplicate network replay is contact, not another accepted product")
	require.GreaterOrEqual(t, h.LastHeartbeat, beforeDuplicate)
	require.False(t, h.StatsReported)
	require.Zero(t, p.packetsReceived.Load())

	refused := proto.Clone(batch).(*data.PacketBatch)
	refused.Sequence = 2
	require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, Batch: refused}))
	_, err = stream.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.EqualValues(t, 1, p.hunterManager.GetAll("edge")[0].PacketsReceived, "refused custody is not new accepted products")
	require.NoError(t, stream.CloseSend())

	// Replace the network owner before processing the original retained record.
	// This deliberately historical dispatch must not contact its successor.
	register()
	successor := p.hunterManager.GetAll("edge")[0]
	output := p.subscriberManager.Add("receipt-replay")
	p.startPacketCustody(ctx)
	select {
	case got := <-output:
		require.Equal(t, id.ProducerSessionId, got.ProducerSessionId)
	case <-ctx.Done():
		t.Fatal("the retained record did not reach its actual consumer")
	}
	require.Eventually(t, func() bool {
		pending, err := p.packetCustody.store.Pending(2)
		return err == nil && len(pending) == 0
	}, 5*time.Second, time.Millisecond)
	require.EqualValues(t, 1, p.packetsReceived.Load(), "processing products remain distinct from network receipts")
	require.Equal(t, successor, p.hunterManager.GetAll("edge")[0], "joined local custody replay cannot mutate current network owner stats or freshness")
}

func TestReliableRetirementReceiptContactPrecedesLocalSettlement(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, certificate, key := pki.identity(t, "central")
	config := reliableMediaConfiguration(t, pki, certificate, key)
	config.MediaRules = MediaRulesConfig{}
	p, err := newTestProcessor(t, config)
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, p, pair, pki.pool)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "retirement-contact", CaptureEpoch: "capture", DestinationId: "central", AckScope: "receiver"}
	stream, ready, err := openRetirementContractStream(t, ctx, address, pki, id, 1)
	require.NoError(t, err)
	require.EqualValues(t, 1, ready.SessionRetirementVersion)
	beforeInput := time.Now().UnixNano()
	require.NoError(t, stream.Send(rawRetirementRequest(id)))
	// The real processing owner has deliberately not been started. Durable
	// seal acceptance is observable while its RPC waits for local settlement.
	require.Eventually(t, func() bool {
		pending, err := p.packetCustody.store.PendingRetirements(4)
		return err == nil && len(pending) == 1
	}, 5*time.Second, time.Millisecond)
	require.Eventually(t, func() bool {
		return p.hunterManager.GetAll("edge")[0].LastHeartbeat >= beforeInput
	}, 5*time.Second, time.Millisecond, "accepted seal contact must be recorded before local retirement completes")
	contact := p.hunterManager.GetAll("edge")[0]
	require.Zero(t, contact.PacketsReceived)
	require.Zero(t, p.packetsReceived.Load())
	p.startPacketCustody(ctx)
	settled, err := stream.Recv()
	require.NoError(t, err)
	require.True(t, settled.Receipt.Retired)
	verifier, err := packetreceipt.LoadVerifier("central", certificate)
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(settled.Receipt, id, nil))
	require.Equal(t, contact, p.hunterManager.GetAll("edge")[0], "local settlement and its signed response do not create a second network input")
	require.NoError(t, stream.CloseSend())
	_, err = stream.Recv()
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, contact, p.hunterManager.GetAll("edge")[0])
}

func TestProxyReliableRetirementContactPrecedesUpstreamSettlement(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, certificate, key := pki.identity(t, "central")
	config := reliableMediaConfiguration(t, pki, certificate, key)
	config.MediaRules = MediaRulesConfig{}
	config.RelayOrigins = map[string][]string{"relay": {"edge"}}
	central, err := newTestProcessor(t, config)
	require.NoError(t, err)
	centralAddress := serveRelayTestProcessor(t, central, pair, pki.pool)
	pair, relayCertificate, relayKey := pki.identity(t, "relay")
	relay, err := newTestProcessor(t, Config{ProcessorID: "relay", ListenAddr: "127.0.0.1:0", UpstreamAddr: centralAddress, TLSEnabled: true, TLSClientAuth: true, TLSCertFile: relayCertificate, TLSKeyFile: relayKey, TLSCAFile: pki.caFile})
	require.NoError(t, err)
	relayAddress := serveRelayTestProcessor(t, relay, pair, pki.pool)
	require.NoError(t, relay.upstreamManager.Start())
	require.Eventually(t, relay.upstreamManager.IsConnected, 5*time.Second, time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: "proxy-retirement-contact", CaptureEpoch: "capture", DestinationId: "central", AckScope: "central"}
	stream, ready, err := openRetirementContractStream(t, ctx, relayAddress, pki, id, 1)
	require.NoError(t, err)
	require.EqualValues(t, 1, ready.SessionRetirementVersion)
	beforeInput := time.Now().UnixNano()
	require.NoError(t, stream.Send(rawRetirementRequest(id)))
	// The real destination durably accepts the seal, but cannot settle it
	// until its processing owner starts. The proxy must already see contact.
	require.Eventually(t, func() bool {
		pending, err := central.packetCustody.store.PendingRetirements(4)
		return err == nil && len(pending) == 1
	}, 5*time.Second, time.Millisecond)
	require.Eventually(t, func() bool {
		return relay.hunterManager.GetAll("edge")[0].LastHeartbeat >= beforeInput
	}, 5*time.Second, time.Millisecond)
	contact := relay.hunterManager.GetAll("edge")[0]
	require.Zero(t, contact.PacketsReceived, "a proxy grants no local accepted products")
	require.Zero(t, relay.packetsReceived.Load())
	central.startPacketCustody(ctx)
	settled, err := stream.Recv()
	require.NoError(t, err)
	require.True(t, settled.Receipt.Retired)
	verifier, err := packetreceipt.LoadVerifier("central", certificate)
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(settled.Receipt, id, nil))
	require.Equal(t, contact, relay.hunterManager.GetAll("edge")[0], "upstream settlement cannot impersonate a later downstream input")
	require.NoError(t, stream.CloseSend())
	_, err = stream.Recv()
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, contact, relay.hunterManager.GetAll("edge")[0])
}

func TestProxyMalformedReliableOperationsCannotRefreshContact(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, certificate, key := pki.identity(t, "central")
	config := reliableMediaConfiguration(t, pki, certificate, key)
	config.MediaRules = MediaRulesConfig{}
	config.RelayOrigins = map[string][]string{"relay": {"edge"}}
	central, err := newTestProcessor(t, config)
	require.NoError(t, err)
	centralAddress := serveRelayTestProcessor(t, central, pair, pki.pool)
	pair, relayCertificate, relayKey := pki.identity(t, "relay")
	relay, err := newTestProcessor(t, Config{ProcessorID: "relay", ListenAddr: "127.0.0.1:0", UpstreamAddr: centralAddress, TLSEnabled: true, TLSClientAuth: true, TLSCertFile: relayCertificate, TLSKeyFile: relayKey, TLSCAFile: pki.caFile})
	require.NoError(t, err)
	relayAddress := serveRelayTestProcessor(t, relay, pair, pki.pool)
	require.NoError(t, relay.upstreamManager.Start())
	require.Eventually(t, relay.upstreamManager.IsConnected, 5*time.Second, time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	for name, mutate := range map[string]func(*data.ReliablePacketMessage){
		"empty-control":       func(m *data.ReliablePacketMessage) { m.Batch = nil },
		"mixed-retirement":    func(m *data.ReliablePacketMessage) { m.RetireSession = true },
		"mismatched-identity": func(m *data.ReliablePacketMessage) { m.Batch.ProducerSessionId = "different" },
		"zero-sequence":       func(m *data.ReliablePacketMessage) { m.Batch.Sequence = 0 },
		"malformed-loss": func(m *data.ReliablePacketMessage) {
			m.Batch, m.LossGeneration, m.Losses = nil, 1, []*data.RawPacketLossRange{{First: 1, Last: 2}, {First: 2, Last: 3}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			id := &data.RawPacketIdentity{SourceId: "edge", ProducerSessionId: name, CaptureEpoch: "capture", DestinationId: "central", AckScope: "central"}
			stream, _, err := openRetirementContractStream(t, ctx, relayAddress, pki, id, 0)
			require.NoError(t, err)
			batch := receiptOwnershipBatch(id.SourceId, 1)
			batch.ProducerSessionId, batch.CaptureEpoch = id.ProducerSessionId, id.CaptureEpoch
			message := &data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, Batch: batch}
			mutate(message)
			before := relay.hunterManager.GetAll("edge")[0]
			require.NoError(t, stream.Send(message))
			_, err = stream.Recv()
			require.Equal(t, codes.InvalidArgument, status.Code(err))
			require.NoError(t, stream.CloseSend())
			require.Equal(t, before, relay.hunterManager.GetAll("edge")[0], "malformed authenticated traffic is not accepted contact")
			require.Zero(t, relay.packetsReceived.Load())
			pending, err := central.packetCustody.store.Pending(4)
			require.NoError(t, err)
			require.Empty(t, pending)
			retirements, err := central.packetCustody.store.PendingRetirements(4)
			require.NoError(t, err)
			require.Empty(t, retirements)
		})
	}
}
