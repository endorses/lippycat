//go:build processor || tap || all

package processor

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetreceipt"
	packetpcap "github.com/endorses/lippycat/internal/pkg/processor/pcap"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func rawRetirementRequest(id *data.RawPacketIdentity) *data.ReliablePacketMessage {
	return &data.ReliablePacketMessage{ProtocolVersion: packetreceipt.ProtocolVersion, Identity: id, RetireSession: true}
}

func TestReliableRetirementWaitsConsumersWithoutBlockingOtherSessions(t *testing.T) {
	pki := newRelayTestPKI(t)
	pair, cert, key := pki.identity(t, "central")
	config := reliableMediaConfiguration(t, pki, cert, key)
	config.MediaRules = MediaRulesConfig{}
	pcapConfig := DefaultPcapWriterConfig()
	pcapConfig.Enabled, pcapConfig.OutputDir = true, t.TempDir()
	config.PcapWriterConfig = pcapConfig
	p, err := newTestProcessor(t, config)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "raw.pcap")
	p.pcapWriter, err = packetpcap.NewWriter(path)
	require.NoError(t, err)
	p.pcapWriter.Start(context.Background())
	address := serveRelayTestProcessor(t, p, pair, pki.pool)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	id := &data.RawPacketIdentity{SourceId: "hunter-a", ProducerSessionId: "session", CaptureEpoch: "epoch", DestinationId: "central", AckScope: "central"}
	stream := openReliableMediaStream(t, ctx, address, pki, id)
	verifier, err := packetreceipt.LoadVerifier("central", cert)
	require.NoError(t, err)
	batch := reliableMediaBatch(t, id, 1)
	batch.Packets[0] = protocolHandoverSIP(t, time.Now(), "INVITE")
	sendReliableMediaBatch(t, stream, verifier, id, batch, false)
	owner, err := p.rawCustodyConsumer(id)
	require.NoError(t, err)
	release, err := owner.Admit()
	require.NoError(t, err)
	t.Cleanup(release)
	p.startPacketCustody(ctx)
	require.Eventually(t, func() bool { return p.packetCustody.store.Stats().PendingRecords == 0 }, 5*time.Second, time.Millisecond)
	require.NoError(t, stream.Send(rawRetirementRequest(id)))
	retired := make(chan *data.ReliablePacketControl, 1)
	received := make(chan error, 1)
	go func() { control, err := stream.Recv(); retired <- control; received <- err }()
	require.Eventually(t, func() bool {
		pending, err := p.packetCustody.store.PendingRetirements(4)
		return err == nil && len(pending) == 1
	}, 5*time.Second, time.Millisecond)
	// A second session can deliver the response evidence needed by the first
	// session's admitted deferred work. The sole worker must remain available.
	sibling := proto.Clone(id).(*data.RawPacketIdentity)
	sibling.ProducerSessionId = "live-sibling"
	siblingBatch := proto.Clone(batch).(*data.PacketBatch)
	siblingBatch.ProducerSessionId = sibling.ProducerSessionId
	_, _, err = p.packetCustody.store.Accept(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: sibling, Batch: siblingBatch})
	require.NoError(t, err)
	p.packetCustody.notify()
	require.Eventually(t, func() bool { return p.packetCustody.replayed.Load() == 2 }, 5*time.Second, time.Millisecond)
	select {
	case result := <-received:
		t.Fatalf("retirement returned before its consumer joined: %v", result)
	default:
	}
	appendBatch := proto.Clone(batch).(*data.PacketBatch)
	appendBatch.Sequence = 2
	_, _, err = p.packetCustody.store.Accept(&data.ReliablePacketMessage{ProtocolVersion: 1, Identity: id, Batch: appendBatch})
	require.ErrorIs(t, err, packetreceipt.ErrSessionSealed)
	release()
	require.NoError(t, <-received)
	control := <-retired
	require.NotNil(t, control)
	require.True(t, control.Receipt.Retired)
	require.NoError(t, verifier.Verify(control.Receipt, id, nil))
	callID := scopedCallKey("live", batch.Packets[0].Metadata.Sip.CallId)
	require.False(t, p.callLifecycle.IsFinalized(callID), "transport retirement cannot terminate shared live call state")
	call, ok := p.callAggregator.GetCall(callID)
	require.True(t, ok)
	require.Equal(t, 2, call.PacketCount)
	p.packetCustody.currentMu.Lock()
	_, retained := p.packetCustody.consumers[captureRecordKey(id, 0)]
	_, siblingRetained := p.packetCustody.consumers[captureRecordKey(sibling, 0)]
	p.packetCustody.currentMu.Unlock()
	require.False(t, retained)
	require.True(t, siblingRetained)
	file, err := os.Open(path)
	require.NoError(t, err)
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	for range 2 {
		raw, _, err := reader.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, batch.Packets[0].Data, raw)
	}
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
	require.NoError(t, file.Close())
	require.NoError(t, stream.Send(rawRetirementRequest(id)))
	retry, err := stream.Recv()
	require.NoError(t, err)
	require.True(t, retry.Receipt.Retired)
	require.NoError(t, verifier.Verify(retry.Receipt, id, nil))
	require.NoError(t, stream.CloseSend())
}

func TestReliableRetirementWaitCancellationAndGenerationLeaveDurableRequest(t *testing.T) {
	store, config := preparedCustodyStore(t)
	p, err := newTestProcessor(t, Config{ProcessorID: "raw-retirement", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	p.packetCustody = &packetCustody{store: store, wake: make(chan struct{}, 1)}
	id := &data.RawPacketIdentity{SourceId: "remote", ProducerSessionId: "session", CaptureEpoch: "transport", DestinationId: config.DestinationID, AckScope: "receiver"}
	message := rawRetirementRequest(id)
	_, _, err = store.Accept(message)
	require.ErrorIs(t, err, packetreceipt.ErrRetirementPending)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = p.waitRawRetirement(ctx, message, func(work func() error) error { return work() })
	require.ErrorIs(t, err, context.Canceled)
	_, err = p.waitRawRetirement(t.Context(), message, func(func() error) error { return status.Error(codes.FailedPrecondition, "retired") })
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	pending, err := store.PendingRetirements(4)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	require.NoError(t, p.settleRawRetirements(t.Context()))
	receipt, err := p.waitRawRetirement(t.Context(), message, func(work func() error) error { return work() })
	require.NoError(t, err)
	require.True(t, receipt.Retired)
}

func TestReliableRetirementRestartCompletesPendingControl(t *testing.T) {
	store, config := preparedCustodyStore(t)
	id := &data.RawPacketIdentity{SourceId: "remote", ProducerSessionId: "session", CaptureEpoch: "transport", DestinationId: config.DestinationID, AckScope: "receiver"}
	_, _, err := store.Accept(rawRetirementRequest(id))
	require.ErrorIs(t, err, packetreceipt.ErrRetirementPending)
	require.NoError(t, store.Close())
	restored, err := packetreceipt.Open(config)
	require.NoError(t, err)
	p, err := newTestProcessor(t, Config{ProcessorID: "raw-restart", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	p.packetCustody = &packetCustody{store: restored, wake: make(chan struct{}, 1)}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p.startPacketCustody(ctx)
	require.Eventually(t, func() bool {
		receipt, _, err := restored.Accept(rawRetirementRequest(id))
		return err == nil && receipt.Retired
	}, 5*time.Second, time.Millisecond)
	require.False(t, p.filterProcessingBlocked())
}

func TestReliableRetirementOutputFailureCannotComplete(t *testing.T) {
	store, config := preparedCustodyStore(t)
	p := preparedCallProcessor(t)
	p.packetCustody = &packetCustody{store: store, wake: make(chan struct{}, 1)}
	id := &data.RawPacketIdentity{SourceId: "remote", ProducerSessionId: "session", CaptureEpoch: "transport", DestinationId: config.DestinationID, AckScope: "receiver"}
	packet := protocolHandoverSIP(t, time.Now(), "INVITE")
	batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: "remote", ProducerSessionId: "session", CaptureEpoch: "transport", Sequence: 1, Packets: []*data.CapturedPacket{packet}})
	require.NoError(t, err)
	require.NoError(t, p.processBatchChecked(batch))
	manager := p.sessionOutputManager.writer
	manager.mu.RLock()
	writer := manager.writers[packet.Metadata.Sip.CallId]
	manager.mu.RUnlock()
	require.NotNil(t, writer)
	writer.mu.Lock()
	require.NoError(t, writer.sipFile.Close())
	writer.mu.Unlock()
	_, _, err = store.Accept(rawRetirementRequest(id))
	require.ErrorIs(t, err, packetreceipt.ErrRetirementPending)
	require.Error(t, p.settleRawRetirements(t.Context()))
	receipt, _, err := store.Accept(rawRetirementRequest(id))
	require.Nil(t, receipt)
	require.ErrorIs(t, err, packetreceipt.ErrRetirementPending)
	// Repair this injected handle fault so test shutdown can close normally.
	writer.mu.Lock()
	writer.sipFile, err = os.OpenFile(writer.sipFilePath, os.O_WRONLY|os.O_APPEND, 0o600)
	writer.mu.Unlock()
	require.NoError(t, err)
	require.NoError(t, p.settleRawRetirements(t.Context()))
}

func TestReliableRetirementRechecksGenerationAfterWait(t *testing.T) {
	store, config := preparedCustodyStore(t)
	p, err := newTestProcessor(t, Config{ProcessorID: "raw-generation", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	p.packetCustody = &packetCustody{store: store, wake: make(chan struct{}, 1)}
	id := &data.RawPacketIdentity{SourceId: "remote", ProducerSessionId: "session", CaptureEpoch: "transport", DestinationId: config.DestinationID, AckScope: "receiver"}
	message := rawRetirementRequest(id)
	_, _, err = store.Accept(message)
	require.ErrorIs(t, err, packetreceipt.ErrRetirementPending)
	var checked atomic.Uint64
	_, err = p.waitRawRetirement(t.Context(), message, func(work func() error) error {
		if checked.Add(1) > 1 {
			return status.Error(codes.FailedPrecondition, "retired")
		}
		return work()
	})
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	receipt, _, err := store.Accept(message)
	require.True(t, errors.Is(err, packetreceipt.ErrRetirementPending))
	require.Nil(t, receipt)
}

func TestReliableRetirementCallWriteFailurePreservesPendingPayload(t *testing.T) {
	store, storeConfig := preparedCustodyStore(t)
	p, dir := preparedAcceptanceProcessor(t)
	p.packetCustody = &packetCustody{store: store, wake: make(chan struct{}, 1)}
	packet := protocolHandoverSIP(t, time.Unix(100, 7), "INVITE")
	message := preparedCustodyMessage(t, packet)
	_, _, err := store.Accept(message)
	require.NoError(t, err)
	_, _, err = store.Accept(rawRetirementRequest(message.Identity))
	require.ErrorIs(t, err, packetreceipt.ErrRetirementPending)
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.WriteFile(dir, []byte("not a directory"), 0o600))
	p.startPacketCustody(t.Context())
	require.Eventually(t, p.filterProcessingBlocked, 5*time.Second, time.Millisecond)
	require.Equal(t, 1, store.Stats().PendingRecords)
	ready, err := store.PendingRetirements(4)
	require.NoError(t, err)
	require.Empty(t, ready)
	receipt, _, err := store.Accept(rawRetirementRequest(message.Identity))
	require.ErrorIs(t, err, packetreceipt.ErrRetirementPending)
	require.Nil(t, receipt)
	require.NoError(t, p.Shutdown())
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.Mkdir(dir, 0o700))
	restored, err := packetreceipt.Open(storeConfig)
	require.NoError(t, err)
	restarted, err := newTestProcessor(t, p.config)
	require.NoError(t, err)
	restarted.packetCustody = &packetCustody{store: restored, wake: make(chan struct{}, 1)}
	restarted.startPacketCustody(t.Context())
	require.Eventually(t, func() bool {
		receipt, _, err := restored.Accept(rawRetirementRequest(message.Identity))
		return err == nil && receipt.Retired
	}, 5*time.Second, time.Millisecond)
	require.False(t, restarted.filterProcessingBlocked())
	require.Zero(t, restored.Stats().PendingRecords)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	file, err := os.Open(filepath.Join(dir, entries[0].Name()))
	require.NoError(t, err)
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	raw, _, err := reader.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, packet.Data, raw)
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
	require.NoError(t, file.Close())
}

func TestReliableRetirementWorkerCannotRestartAcrossClose(t *testing.T) {
	store, _ := preparedCustodyStore(t)
	p, err := newTestProcessor(t, Config{ProcessorID: "raw-worker-owner", ListenAddr: "127.0.0.1:0"})
	require.NoError(t, err)
	p.packetCustody = &packetCustody{store: store, wake: make(chan struct{}, 1)}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var callers sync.WaitGroup
	for range 8 {
		callers.Add(1)
		go func() { defer callers.Done(); p.startPacketCustody(ctx) }()
	}
	closed := make(chan error, 1)
	go func() { closed <- p.closePacketCustody() }()
	callers.Wait()
	require.NoError(t, <-closed)
	// A stale start must not create a new consumer on the closed store or turn
	// a clean shutdown into a durable-policy processing fault.
	p.startPacketCustody(context.Background())
	p.packetCustody.wg.Wait()
	require.False(t, p.filterProcessingBlocked())
	_, err = store.Pending(1)
	require.ErrorIs(t, err, os.ErrClosed)
}
