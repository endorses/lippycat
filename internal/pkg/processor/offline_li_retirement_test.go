//go:build (processor || tap || all) && li && linux

package processor

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/li"
	"github.com/endorses/lippycat/internal/pkg/li/delivery"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/securestore"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"
)

func TestReliableOfflineRetirementJoinsActualLIReorderConsumer(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, certificate, key := pki.identity(t, "central")
	config := storageKeyStartupConfig(t)
	config.ProcessorID, config.ListenAddr, config.MaxHunters = "central", "127.0.0.1:0", 1
	config.TLSEnabled, config.TLSClientAuth = true, true
	config.TLSCertFile, config.TLSKeyFile, config.TLSCAFile = certificate, key, pki.caFile
	config.LICallCorrelation = li.DefaultCallCorrelationConfig()
	config.LICallCorrelation.SessionHeaders = []string{"X-Test-Session"}
	storeConfig := packetreceipt.StoreConfig{Directory: filepath.Join(t.TempDir(), "custody"), DestinationID: "central", Protection: "encrypted",
		Keys: securestore.KeyConfig{Active: storageKeyRef(t, "custody-test", 91)}, MaxBytes: 1 << 20, MaxRecordBytes: 16384, MaxRecords: 8, MaxSessions: 4, MaxLossRanges: 4}
	require.NoError(t, packetreceipt.Initialize(storeConfig))
	config.PacketCustody = PacketCustodyConfig{Enabled: true, Store: storeConfig, AuthorityID: "central", SigningCertificate: certificate, SigningKey: key}
	p, err := newTestProcessor(t, config)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	p.ctx, p.cancel = context.WithCancel(ctx)
	require.NoError(t, p.startLIManager())

	port, products := correlationMDF(t)
	did, xid := uuid.New(), uuid.New()
	require.NoError(t, p.liManager.CreateDestination(&li.Destination{DID: did, Address: "127.0.0.1", Port: port, X3Enabled: true}))
	require.NoError(t, p.liManager.ActivateTask(&li.InterceptTask{XID: xid, Targets: []li.TargetIdentity{{Type: li.TargetTypeIPv6Address, Value: dirCoreAddr}}, DestinationIDs: []uuid.UUID{did}, DeliveryType: li.DeliveryX3Only}))
	task, err := p.liManager.GetTaskDetails(xid)
	require.NoError(t, err)
	filter := "li-" + xid.String() + "-0"
	at, heldAt := time.Unix(100, 7), time.Unix(101, 9)
	entered, release := make(chan delivery.ReorderEntry, 1), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	// Cleanup must open the deterministic gate before Processor.Shutdown joins
	// delivery workers, including when an assertion ends the test early.
	t.Cleanup(unblock)
	budget := delivery.NewReorderBudget(1 << 20)
	buffer := delivery.NewBudgetedCallAwareReorderBuffer(func(entry delivery.ReorderEntry) {
		if entry.Metadata.CapturedAt.Equal(heldAt) {
			entered <- entry
			<-release
		}
		p.emitOrderedX3(xid, task.ActivationGeneration, entry)
	}, time.Hour, budget, recordBufferedX3Discard)
	require.NotNil(t, buffer)
	buffer.SetWorkerGroup(liReorderWorkers)
	liReorderBuffers.Store(liOrderedBufferKey(xid, task.ActivationGeneration), buffer)

	address := serveRelayTestProcessor(t, p, pair, pki.pool)
	clientPair, _, _ := pki.identity(t, "hunter-a")
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{clientPair}, RootCAs: pki.pool})))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, conn.Close()) })
	registered, err := management.NewManagementServiceClient(conn).RegisterHunter(ctx, &management.HunterRegistration{HunterId: "hunter-a", PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion})
	require.NoError(t, err)
	require.True(t, registered.Accepted)
	verifier, err := packetreceipt.LoadVerifier("central", certificate)
	require.NoError(t, err)
	open := func(identity *data.RawPacketIdentity) data.ReliablePacketService_StreamReliablePacketsClient {
		stream, err := data.NewReliablePacketServiceClient(conn).StreamReliablePackets(ctx)
		require.NoError(t, err)
		require.NoError(t, stream.Send(&data.ReliablePacketMessage{ProtocolVersion: packetreceipt.ProtocolVersion, Identity: identity, PacketViewProfile: packetwire.OriginalPacketViewProfile, OfflineProvenanceVersion: packetwire.OfflineProvenanceVersion, SessionRetirementVersion: packetreceipt.SessionRetirementVersion}))
		ready, err := stream.Recv()
		require.NoError(t, err)
		require.EqualValues(t, packetwire.OfflineProvenanceVersion, ready.OfflineProvenanceVersion)
		require.EqualValues(t, packetreceipt.SessionRetirementVersion, ready.SessionRetirementVersion)
		require.NoError(t, verifier.Verify(ready.Receipt, identity, nil))
		return stream
	}
	identity := &data.RawPacketIdentity{SourceId: "hunter-a", ProducerSessionId: "finite", CaptureEpoch: "transport", DestinationId: "central", AckScope: "central"}
	stream := open(identity)
	makeRTPBatch := func(sequence uint64, rtpSequence uint16, capturedAt time.Time) *data.PacketBatch {
		payload := make([]byte, 16)
		payload[0], payload[1] = 0x80, 104
		binary.BigEndian.PutUint16(payload[2:4], rtpSequence)
		binary.BigEndian.PutUint32(payload[8:12], 42)
		ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP(dirCoreAddr), DstIP: net.ParseIP(dirGWAddr)}
		udp := &layers.UDP{SrcPort: 35448, DstPort: 40696}
		require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
		frame := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(frame, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload(payload)))
		packet := &data.CapturedPacket{Data: append([]byte(nil), frame.Bytes()...), LinkType: uint32(layers.LinkTypeRaw), InterfaceName: "capture0", MatchedFilterIds: []string{filter}, DirectMatchedFilterIds: []string{filter},
			Metadata: &data.PacketMetadata{Protocol: "RTP", Transport: "udp", SrcIp: dirCoreAddr, DstIp: dirGWAddr, SrcPort: 35448, DstPort: 40696,
				Rtp: &data.RTPMetadata{Ssrc: 42, Sequence: uint32(rtpSequence), PayloadType: 104}}}
		packet = withOfflineLICapture(t, packet, capturedAt, capturedAt, false, false)
		return &data.PacketBatch{HunterId: identity.SourceId, ProducerSessionId: identity.ProducerSessionId, CaptureEpoch: identity.CaptureEpoch, Sequence: sequence, Packets: []*data.CapturedPacket{packet}}
	}
	p.startPacketCustody(ctx)
	first := makeRTPBatch(1, 10, at)
	sendReliableMediaBatch(t, stream, verifier, identity, first, false)
	firstProduct := receiveProduct(t, products)
	require.Equal(t, first.Packets[0].Data, firstProduct.Payload)
	held := makeRTPBatch(2, 12, heldAt)
	sendReliableMediaBatch(t, stream, verifier, identity, held, false)
	require.Eventually(t, func() bool { return p.packetCustody.replayed.Load() == 2 }, 5*time.Second, time.Millisecond)
	p.packetCustody.currentMu.Lock()
	owner := p.packetCustody.consumers[captureRecordKey(identity, 0)]
	p.packetCustody.currentMu.Unlock()
	require.NotNil(t, owner)
	require.False(t, owner.Ready(), "the real gap entry retains its production custody lease after batch processing")
	p.callCompositionMu.Lock()
	capture := p.preparedSessions[captureRecordKey(identity, 0)]
	p.callCompositionMu.Unlock()
	require.NotNil(t, capture)
	require.NoError(t, stream.Send(rawRetirementRequest(identity)))
	type retirementResult struct {
		control *data.ReliablePacketControl
		err     error
	}
	retired := make(chan retirementResult, 1)
	go func() { control, err := stream.Recv(); retired <- retirementResult{control, err} }()
	require.Eventually(t, func() bool {
		pending, err := p.packetCustody.store.PendingRetirements(4)
		return err == nil && len(pending) == 1 && proto.Equal(pending[0], identity)
	}, 5*time.Second, time.Millisecond)

	// Move the accepted gap into its actual delivery callback. The gate holds
	// that consumer, rather than a synthetic rawConsumerOwner.Admit lease.
	drained := make(chan struct{})
	go func() { buffer.Stop(); buffer.Wait(); close(drained) }()
	select {
	case entry := <-entered:
		require.NotNil(t, entry.OnComplete)
		require.Len(t, entry.DeferredCopies, 1)
	case <-ctx.Done():
		t.Fatal("accepted LI gap did not reach the delivery gate")
	}
	// The single custody worker must stay available while that LI consumer is
	// outstanding; a second authenticated session supplies an independent file.
	sibling := proto.Clone(identity).(*data.RawPacketIdentity)
	sibling.ProducerSessionId = "sibling"
	siblingStream := open(sibling)
	siblingPacket := withOfflineLICapture(t, preparedDNSPacket(t, at), at, at, false, false)
	siblingBatch := &data.PacketBatch{HunterId: sibling.SourceId, ProducerSessionId: sibling.ProducerSessionId, CaptureEpoch: sibling.CaptureEpoch, Sequence: 1, Packets: []*data.CapturedPacket{siblingPacket}}
	sendReliableMediaBatch(t, siblingStream, verifier, sibling, siblingBatch, false)
	require.Eventually(t, func() bool { return p.packetCustody.replayed.Load() == 3 }, 5*time.Second, time.Millisecond)
	require.False(t, owner.Ready())
	receipt, _, err := p.packetCustody.store.Accept(rawRetirementRequest(identity))
	require.Nil(t, receipt)
	require.ErrorIs(t, err, packetreceipt.ErrRetirementPending)
	select {
	case result := <-retired:
		t.Fatalf("retirement returned while actual LI delivery was held: control=%v error=%v", result.control, result.err)
	default:
	}
	capture.mu.Lock()
	finishedEarly := capture.finished
	capture.mu.Unlock()
	require.False(t, finishedEarly)

	unblock()
	select {
	case <-drained:
	case <-ctx.Done():
		t.Fatal("LI reorder callback did not join after gate release")
	}
	select {
	case result := <-retired:
		require.NoError(t, result.err)
		require.NotNil(t, result.control)
		require.True(t, result.control.Receipt.Retired)
		require.EqualValues(t, packetreceipt.SessionRetirementVersion, result.control.Receipt.SessionRetirementVersion)
		require.NoError(t, verifier.Verify(result.control.Receipt, identity, nil))
	case <-ctx.Done():
		t.Fatal("joined LI consumer did not release signed transport retirement")
	}
	heldProduct := receiveProduct(t, products)
	require.Equal(t, held.Packets[0].Data, heldProduct.Payload)
	require.True(t, owner.Ready())
	require.Zero(t, budget.Used(), "stopped ordering owns no retained objects, bytes, timers or callback tail")
	p.packetCustody.currentMu.Lock()
	_, retainedOwner := p.packetCustody.consumers[captureRecordKey(identity, 0)]
	p.packetCustody.currentMu.Unlock()
	p.callCompositionMu.Lock()
	_, retainedCapture := p.preparedSessions[captureRecordKey(identity, 0)]
	_, siblingCapture := p.preparedSessions[captureRecordKey(sibling, 0)]
	p.callCompositionMu.Unlock()
	require.False(t, retainedOwner)
	require.False(t, retainedCapture)
	require.True(t, siblingCapture, "retiring one session leaves its sibling's physical owner active")
	require.Zero(t, p.packetCustody.store.Stats().PendingRecords)
	pending, err := p.packetCustody.store.PendingRetirements(4)
	require.NoError(t, err)
	require.Empty(t, pending)
	require.False(t, p.filterProcessingBlocked())
	require.NoError(t, stream.CloseSend())
	require.NoError(t, siblingStream.CloseSend())
}
