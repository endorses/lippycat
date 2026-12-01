//go:build processor || tap || all

package processor

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestPreparedCustodyFormatDoesNotRelabelLegacyLiveBatch(t *testing.T) {
	raw, _ := custodyClockLegacy(t, 123)
	runtime := &packetCustody{}
	batch, err := decodeTransportBatch(raw, packetwire.OfflineProvenanceVersion)
	require.NoError(t, err)
	require.Zero(t, batch.OfflineProvenanceVersion)
	require.False(t, batch.HistoricalReplay)
	require.Equal(t, pipeline.SourceGRPC, batch.Envelopes[0].Source.Kind)
	require.NoError(t, runtime.applyObservationTimes(custodyClockIdentity(), raw, batch, true))
	require.False(t, batch.HistoricalReplay)
	at := time.Unix(4, 5)
	raw, _ = custodyClockFile(t, at, &at)
	batch, err = decodeTransportBatch(raw, packetwire.OfflineProvenanceVersion)
	require.NoError(t, err)
	require.True(t, batch.HistoricalReplay)
	require.ErrorIs(t, func() error { _, err := decodeTransportBatch(raw, 0); return err }(), packetwire.ErrOfflineProvenanceUnsupported)
}

func TestReliableOfflineFactsCallsReconnectAndJoinedRetirement(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, cert, key := pki.identity(t, "central")
	config := reliableMediaConfiguration(t, pki, cert, key)
	config.MediaRules = MediaRulesConfig{}
	pcap := DefaultPcapWriterConfig()
	pcap.Enabled = true
	pcap.OutputDir = t.TempDir()
	config.PcapWriterConfig = pcap
	p, err := newTestProcessor(t, config)
	require.NoError(t, err)
	address := serveRelayTestProcessor(t, p, pair, pki.pool)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	clientPair, _, _ := pki.identity(t, "hunter-a")
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{clientPair}, RootCAs: pki.pool})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	managementClient := management.NewManagementServiceClient(conn)
	registered, err := managementClient.RegisterHunter(ctx, &management.HunterRegistration{HunterId: "hunter-a", PacketViewProfile: 1, OfflineProvenanceVersion: 1})
	require.NoError(t, err)
	require.EqualValues(t, 1, registered.OfflineProvenanceVersion)
	verifier, err := packetreceipt.LoadVerifier("central", cert)
	require.NoError(t, err)
	identity := &data.RawPacketIdentity{SourceId: "hunter-a", ProducerSessionId: "finite", CaptureEpoch: "transport", DestinationId: "central", AckScope: "central"}
	open := func() data.ReliablePacketService_StreamReliablePacketsClient {
		stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
		require.NoError(t, err)
		require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: identity, PacketViewProfile: 1, OfflineProvenanceVersion: 1, SessionRetirementVersion: 1}))
		ready, err := stream.Recv()
		require.NoError(t, err)
		require.EqualValues(t, 1, ready.OfflineProvenanceVersion)
		require.EqualValues(t, 1, p.packetCustody.store.OfflineProvenanceVersion())
		require.NoError(t, verifier.Verify(ready.Receipt, identity, nil))
		return stream
	}
	stream := open()
	modern, err := data.NewDataServiceClient(conn).SubscribePackets(ctx, &data.SubscribeRequest{ClientId: "modern-file", PacketViewProfile: 1, OfflineProvenanceVersion: 1})
	require.NoError(t, err)
	legacy, err := data.NewDataServiceClient(conn).SubscribePackets(ctx, &data.SubscribeRequest{ClientId: "legacy-file", PacketViewProfile: 1})
	require.NoError(t, err)
	require.Eventually(t, func() bool { return p.subscriberManager.Count() == 2 }, time.Second*5, time.Millisecond)
	p.startPacketCustody(ctx)
	makeBatch := func(sequence uint64, argument uint32) *data.PacketBatch {
		packet := preparedCallPacket(t, "same-call", argument, 0, 0)
		return &data.PacketBatch{HunterId: identity.SourceId, ProducerSessionId: identity.ProducerSessionId, CaptureEpoch: identity.CaptureEpoch, Sequence: sequence, Packets: []*data.CapturedPacket{packet}}
	}
	first := makeBatch(1, 0)
	require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: identity, Batch: first, CurrentCapture: true}))
	receipt, err := stream.Recv()
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(receipt.Receipt, identity, first))
	observed, err := modern.Recv()
	require.NoError(t, err)
	require.Equal(t, first.Packets[0].Data, observed.Packets[0].Data)
	require.True(t, proto.Equal(first.Packets[0].OfflineProvenance, observed.Packets[0].OfflineProvenance))
	_, err = legacy.Recv()
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	p.callCompositionMu.Lock()
	owner := p.preparedSessions[captureRecordKey(identity, 0)]
	p.callCompositionMu.Unlock()
	require.NotNil(t, owner)
	require.NoError(t, stream.CloseSend())
	_, err = stream.Recv()
	require.ErrorIs(t, err, io.EOF)
	stream = open()
	second := makeBatch(2, 1)
	require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: identity, Batch: second}))
	receipt, err = stream.Recv()
	require.NoError(t, err)
	require.NoError(t, verifier.Verify(receipt.Receipt, identity, second))
	observed, err = modern.Recv()
	require.NoError(t, err)
	require.True(t, proto.Equal(second.Packets[0].OfflineProvenance, observed.Packets[0].OfflineProvenance))
	p.callCompositionMu.Lock()
	sameOwner := p.preparedSessions[captureRecordKey(identity, 0)]
	p.callCompositionMu.Unlock()
	require.Same(t, owner, sameOwner)
	require.Len(t, p.callAggregator.GetCalls(), 2, "argument identity keeps identical Call-IDs separate across reconnect")
	require.NoError(t, stream.Send(rawRetirementRequest(identity)))
	retired, err := stream.Recv()
	require.NoError(t, err)
	require.True(t, retired.Receipt.Retired)
	require.NoError(t, verifier.Verify(retired.Receipt, identity, nil))
	p.callCompositionMu.Lock()
	remaining := len(p.preparedSessions)
	p.callCompositionMu.Unlock()
	require.Zero(t, remaining)
	require.Zero(t, p.sessionOutputManager.Telemetry().ActiveWriters)
	pending, err := p.packetCustody.store.Pending(4)
	require.NoError(t, err)
	require.Empty(t, pending)
	require.NoError(t, stream.CloseSend())
}

// Keep exact imported source clocks independent from transport/wall timestamps.
func TestRemotePreparedCaptureIsBoundToFullTransportIdentity(t *testing.T) {
	store, _ := preparedCustodyStore(t)
	p := preparedCallProcessor(t)
	p.packetCustody = &packetCustody{store: store, wake: make(chan struct{}, 1)}
	batch := preparedEventBatch(t, preparedCallPacket(t, "call", 0, 0, 0))
	id := &data.RawPacketIdentity{SourceId: batch.SourceID, ProducerSessionId: batch.ProducerSessionID, CaptureEpoch: batch.CaptureEpoch, DestinationId: "prepared-destination", AckScope: "receiver"}
	first, err := p.beginPreparedCallCaptureForSession(batch, id)
	require.NoError(t, err)
	same, err := p.beginPreparedCallCaptureForSession(batch, proto.Clone(id).(*data.RawPacketIdentity))
	require.NoError(t, err)
	require.Same(t, first, same)
	sibling := proto.Clone(id).(*data.RawPacketIdentity)
	sibling.AckScope = "central"
	other, err := p.beginPreparedCallCaptureForSession(batch, sibling)
	require.NoError(t, err)
	require.NotSame(t, first, other)
	require.NotEqual(t, first.scope, other.scope)
	require.NoError(t, first.ProcessBatch(batch))
	require.NoError(t, first.Finish(t.Context()))
	require.NoError(t, other.Finish(t.Context()))
	legacy := &source.PacketBatch{}
	require.Zero(t, legacy.ReplayPass)
}

func TestReliableOfflineRelayPreservesNegotiationAndDurableFacts(t *testing.T) {
	for _, selected := range []uint32{0, 1} {
		t.Run(fmt.Sprint(selected), func(t *testing.T) {
			pki := newRelayTestPKI(t)
			pair, cert, key := pki.identity(t, "central")
			config := reliableMediaConfiguration(t, pki, cert, key)
			config.MediaRules = MediaRulesConfig{}
			config.RelayOrigins = map[string][]string{"relay": {"hunter-a"}}
			central, err := newTestProcessor(t, config)
			require.NoError(t, err)
			address := serveRelayTestProcessor(t, central, pair, pki.pool, grpc.UnaryInterceptor(func(ctx context.Context, request any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
				if registration, ok := request.(*management.ProcessorRegistration); ok {
					registration.OfflineProvenanceVersion = selected
					if selected == 0 {
						registration.FragmentOriginalsVersion, registration.FragmentViewRecipeVersion = 0, 0
						registration.BestEffortReplayRelayVersion = 0
						registration.OfflineTcpOriginalsVersion = 0
						registration.ReliableOfflineTcpOriginalsVersion = 0
					}
				}
				return handler(ctx, request)
			}))
			pair, cert, key = pki.identity(t, "relay")
			relay, err := newTestProcessor(t, Config{ProcessorID: "relay", ListenAddr: "127.0.0.1:0", UpstreamAddr: address, TLSEnabled: true, TLSClientAuth: true, TLSCAFile: pki.caFile, TLSCertFile: cert, TLSKeyFile: key})
			require.NoError(t, err)
			relayAddress := serveRelayTestProcessor(t, relay, pair, pki.pool)
			require.NoError(t, relay.upstreamManager.Start())
			require.Eventually(t, relay.upstreamManager.IsConnected, 5*time.Second, time.Millisecond)
			pair, _, _ = pki.identity(t, "hunter-a")
			conn, err := grpc.NewClient(relayAddress, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}, RootCAs: pki.pool})))
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, conn.Close()) })
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			_, err = management.NewManagementServiceClient(conn).RegisterHunter(ctx, &management.HunterRegistration{HunterId: "hunter-a", PacketViewProfile: 1, OfflineProvenanceVersion: 1})
			require.NoError(t, err)
			identity := &data.RawPacketIdentity{SourceId: "hunter-a", ProducerSessionId: "finite", CaptureEpoch: "transport", DestinationId: "central", AckScope: "central"}
			stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
			require.NoError(t, err)
			require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: identity, PacketViewProfile: 1, OfflineProvenanceVersion: 1, SessionRetirementVersion: 1}))
			ready, err := stream.Recv()
			require.NoError(t, err)
			require.Equal(t, selected, ready.OfflineProvenanceVersion)
			verifier, err := packetreceipt.LoadVerifier("central", central.config.PacketCustody.SigningCertificate)
			require.NoError(t, err)
			require.NoError(t, verifier.Verify(ready.Receipt, identity, nil))
			batch := &data.PacketBatch{HunterId: identity.SourceId, ProducerSessionId: identity.ProducerSessionId, CaptureEpoch: identity.CaptureEpoch, Sequence: 1, Packets: []*data.CapturedPacket{preparedCallPacket(t, "relay-file", 0, 0, 0)}}
			require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: identity, Batch: batch}))
			control, recvErr := stream.Recv()
			pending, err := central.packetCustody.store.Pending(4)
			require.NoError(t, err)
			if selected == 0 {
				require.Equal(t, codes.FailedPrecondition, status.Code(recvErr))
				require.Empty(t, pending)
			} else {
				require.NoError(t, recvErr)
				require.NoError(t, verifier.Verify(control.Receipt, identity, batch))
				require.Len(t, pending, 1)
				require.True(t, proto.Equal(batch, pending[0].Batch))
			}
			require.NoError(t, stream.CloseSend())
		})
	}
}

func TestRemotePreparedEventOwnersKeepIndependentClocksAndSelectiveEOF(t *testing.T) {
	p, sink := preparedEventProcessor(t)
	store, _ := preparedCustodyStore(t)
	p.packetCustody = &packetCustody{store: store, wake: make(chan struct{}, 1)}
	future := time.Date(2400, 1, 1, 0, 0, 0, 7, time.UTC)
	old := time.Unix(10, 9)
	makeBatch := func(at time.Time) *source.PacketBatch {
		return preparedEventBatch(t, withOfflineLICapture(t, preparedDNSPacket(t, at), at, at, false, false))
	}
	firstBatch, secondBatch := makeBatch(future), makeBatch(old)
	identity := &data.RawPacketIdentity{SourceId: firstBatch.SourceID, ProducerSessionId: firstBatch.ProducerSessionID, CaptureEpoch: firstBatch.CaptureEpoch, DestinationId: "central", AckScope: "central"}
	first, err := p.beginPreparedCallCaptureForSession(firstBatch, identity)
	require.NoError(t, err)
	identity.AckScope = "receiver"
	second, err := p.beginPreparedCallCaptureForSession(secondBatch, identity)
	require.NoError(t, err)
	require.NoError(t, first.ProcessBatch(firstBatch))
	require.NoError(t, first.Finish(t.Context()))
	// EOF for the future owner cannot close or advance the older owner's clock.
	require.NoError(t, second.ProcessBatch(secondBatch))
	require.NoError(t, second.Finish(t.Context()))
	observed := preparedDNSEvents(t, p, sink)
	require.Len(t, observed, 2)
	require.True(t, observed[0].Envelope().Timestamp.Equal(future))
	require.True(t, observed[1].Envelope().Timestamp.Equal(old))
}

func TestLiveCustodyCallSnapshotsRemainAvailableUntilPreparedPopulation(t *testing.T) {
	p := preparedCallProcessor(t)
	// Constructor-selected closed namespaces are also used by live-only custody.
	p.preparedCallScopes.Store(true)
	_, err := p.correlatedCallSnapshot()
	require.NoError(t, err)
	store, _ := preparedCustodyStore(t)
	p.packetCustody = &packetCustody{store: store, wake: make(chan struct{}, 1)}
	batch := preparedEventBatch(t, preparedCallPacket(t, "scoped-file", 0, 0, 0))
	id := &data.RawPacketIdentity{SourceId: batch.SourceID, ProducerSessionId: batch.ProducerSessionID, CaptureEpoch: batch.CaptureEpoch, DestinationId: "central", AckScope: "central"}
	capture, err := p.beginPreparedCallCaptureForSession(batch, id)
	require.NoError(t, err)
	_, err = p.correlatedCallSnapshot()
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.NoError(t, capture.Finish(t.Context()))
	_, err = p.correlatedCallSnapshot()
	require.Equal(t, codes.FailedPrecondition, status.Code(err), "retained prepared call history cannot be relabeled after EOF")
}
