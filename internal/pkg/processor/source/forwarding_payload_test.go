package source

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func payloadSource(t *testing.T, limit uint64) *LocalSource {
	t.Helper()
	s := NewLocalSource(LocalSourceConfig{ForwardingPayloadBytes: limit, BatchSize: 1, BatchBuffer: 1})
	s.ctx = t.Context()
	t.Cleanup(s.radiusProcessor.Close)
	return s
}

func TestNativeForwardingPayloadDefaultsAndSharedCaptureOwner(t *testing.T) {
	s := payloadSource(t, 0)
	require.Equal(t, payloadbudget.DefaultBytes, s.config.ForwardingPayloadBytes)
	require.Equal(t, payloadbudget.DefaultBytes, s.ForwardingPayloadSnapshot().Limit)
	for range 2 {
		pb, err := s.newPacketBuffer()
		require.NoError(t, err)
		data := buildUDPPacket(t, 9999, "packet").Packet
		require.True(t, pb.Send(capture.PacketInfo{Packet: data}))
		info := <-pb.Receive()
		require.EqualValues(t, len(data.Data()), s.ForwardingPayloadSnapshot().Bytes)
		info.ReleaseForwardingPayload()
		pb.Close()
		require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	}
}

func TestNativeForwardingPayloadSharedViewsAndConsumerCompletion(t *testing.T) {
	s := payloadSource(t, 8)
	bytes := []byte("12345678")
	first := &pipeline.PacketEnvelope{Data: bytes}
	second := &pipeline.PacketEnvelope{Data: bytes[2:6]}
	s.appendEnvelopeDirect(first, nil, nil, nil)
	batch := <-s.Batches()
	s.appendEnvelopeDirect(second, nil, nil, nil)
	require.EqualValues(t, 8, s.ForwardingPayloadSnapshot().Bytes)
	batch.RunAfterProcess()
	require.EqualValues(t, 8, s.ForwardingPayloadSnapshot().Bytes)
	secondBatch := <-s.Batches()
	// Processor policy trimming may remove the final visible envelope. The
	// captured ownership list must still retire its queue reservation.
	secondBatch.Envelopes = nil
	secondBatch.RunAfterProcess()
	secondBatch.RunAfterProcess()
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	require.Zero(t, s.ForwardingPayloadSnapshot().Allocations)
}

func TestNativeForwardingPayloadRefusalAndPolicyTrimRelease(t *testing.T) {
	s := payloadSource(t, 8)
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("12345678")}, nil, nil, nil)
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("overflow")}, nil, nil, nil)
	require.EqualValues(t, 1, s.Stats().BatchChannelDrops)
	require.EqualValues(t, 1, s.localBatchStats().GetForwardingPayloadRefusedPacketProducts())
	(<-s.Batches()).RunAfterProcess()
	s.config.BatchSize = 2
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("trim")}, nil, nil, func(*pipeline.PacketEnvelope) bool { return false })
	s.sendBatch()
	require.Empty(t, s.Batches())
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestNativeForwardingPayloadRetirementDoesNotAcknowledgeBarrier(t *testing.T) {
	s := payloadSource(t, 8)
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("12345678")}, nil, nil, nil)
	batch := <-s.Batches()
	acknowledged := false
	s.batches <- &PacketBatch{AfterProcess: []func(){func() { acknowledged = true }}}
	s.closeForwardingPayloads(true)
	require.False(t, acknowledged)
	require.EqualValues(t, 8, s.ForwardingPayloadSnapshot().Bytes, "dequeued consumer still owns its packet")
	batch.RunAfterProcess()
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	close(s.batches)
	s.closeForwardingPayloads(true)
}

func TestNativeForwardingPayloadFiniteBackpressureAndCancellation(t *testing.T) {
	s := payloadSource(t, 8)
	s.config.OfflineFiles = []string{"finite"}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.ctx = ctx
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("12345678")}, nil, nil, nil)
	first := <-s.Batches()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("next"), Metadata: &pipeline.Metadata{Payload: []byte{1, 2}}}, nil, nil, nil)
	}()
	select {
	case <-done:
		t.Fatal("finite admission did not retain backpressure")
	case <-time.After(10 * time.Millisecond):
	}
	require.EqualValues(t, 8, s.ForwardingPayloadSnapshot().Bytes)
	first.RunAfterProcess()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("finite admission did not resume")
	}
	(<-s.Batches()).RunAfterProcess()
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("12345678")}, nil, nil, nil)
	done = make(chan struct{})
	go func() {
		defer close(done)
		s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: []byte("last"), Metadata: &pipeline.Metadata{Payload: []byte{1, 2}}}, nil, nil, nil)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("finite cancellation stranded admission")
	}
	s.closeForwardingPayloads(true)
	require.Zero(t, s.localBatchStats().GetForwardingPayloadRefusedPacketProducts())
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func nativeFinitePayloadCharge(t *testing.T, raw []byte) uint64 {
	t.Helper()
	packet := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
	metadata, err := grpcadapter.MetadataReservationBytes(protocolmeta.Enrich(packet, nil, false))
	require.NoError(t, err)
	return uint64(len(raw)) + metadata
}

func TestNativeFinitePayloadOneRecordAllowanceFlushesPartialBatch(t *testing.T) {
	at := time.Unix(1000, 0)
	path := finiteLocalFile(t, false, at, at.Add(time.Nanosecond), at.Add(2*time.Nanosecond), at.Add(3*time.Nanosecond))
	// Each raw record and its encoded metadata fit exactly once. A high batch
	// threshold must not strand the reader behind a partial batch.
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, ForwardingPayloadBytes: nativeFinitePayloadCharge(t, finiteLocalFrame(t, 0)), BatchSize: 100, BatchTimeout: time.Hour})
	_, done := finiteLocalStart(t, s)
	batches := finiteLocalCollect(t, s)
	require.NoError(t, finiteLocalResult(t, done))
	require.Equal(t, []byte{0, 1, 2, 3}, finiteLocalMarkers(t, batches))
	require.Zero(t, s.Stats().PacketsDropped)
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestNativeFiniteSuccessfulEOFLeavesPublishedOwnershipForConsumer(t *testing.T) {
	path := finiteLocalFile(t, false, time.Unix(1000, 0))
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BatchSize: 1, ForwardingPayloadBytes: 1024})
	_, done := finiteLocalStart(t, s)
	require.NoError(t, finiteLocalResult(t, done))
	require.Positive(t, s.ForwardingPayloadSnapshot().Bytes)
	batch, ok := <-s.Batches()
	require.True(t, ok)
	batch.RunAfterProcess()
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

type finiteDerivedPayloadAssembler struct {
	source    *LocalSource
	injected  capture.PacketInfo
	completed int
}

func (*finiteDerivedPayloadAssembler) FinishCapture(context.Context) error { return nil }

func (a *finiteDerivedPayloadAssembler) AssemblePacket(capture.PacketInfo) bool {
	// Exercise the strongest dependency: semantic delivery occurs synchronously
	// before the raw caller can relinquish its packet lease.
	a.source.processTCPInjection(InjectedPacket{PacketInfo: a.injected, AfterProcess: func() { a.completed++ }})
	return true
}

func TestNativeFiniteDerivedCoexistenceFailurePreservesPublishedPrefix(t *testing.T) {
	for _, batchSize := range []int{1, 100} {
		t.Run(fmt.Sprint(batchSize), func(t *testing.T) {
			prefix := finiteLocalFrame(t, 17)
			raw := buildTCPPacket(t, 1)
			derived := buildUDPPacket(t, 9999, strings.Repeat("x", int(nativeFinitePayloadCharge(t, prefix))))
			// This injected fixture has no precomputed metadata; only its raw data is retained.
			limit := uint64(len(raw.Packet.Data()) + len(derived.Packet.Data()) - 1)
			require.Greater(t, limit, nativeFinitePayloadCharge(t, prefix)+uint64(len(raw.Packet.Data())))
			require.Greater(t, limit, uint64(len(derived.Packet.Data())), "injected derived record individually fits")
			path := originalRecordFile(t, layers.LinkTypeEthernet, prefix, raw.Packet.Data())
			s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BatchSize: batchSize, BatchTimeout: time.Hour, BatchBuffer: 4, ForwardingPayloadBytes: limit})
			assembler := &finiteDerivedPayloadAssembler{source: s, injected: derived}
			s.SetTCPAssembler(assembler)
			_, done := finiteLocalStart(t, s)
			err := finiteLocalResult(t, done)
			require.ErrorIs(t, err, ErrFinitePayloadCoexistence)
			require.Equal(t, 1, assembler.completed)
			require.EqualValues(t, 1, s.localBatchStats().GetForwardingPayloadRefusedPacketProducts())
			require.Zero(t, s.Stats().BatchChannelDrops, "resource refusal must not masquerade as a transient live drop")
			batches := finiteLocalCollect(t, s)
			require.Equal(t, []byte{17}, finiteLocalMarkers(t, batches))
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)

		})
	}
}

type finiteMetadataPayloadAssembler struct {
	source        *LocalSource
	metadataBytes int
}

func (*finiteMetadataPayloadAssembler) FinishCapture(context.Context) error { return nil }
func (a *finiteMetadataPayloadAssembler) AssemblePacket(info capture.PacketInfo) bool {
	// This selected product fits alone but its independent metadata cannot fit
	// alongside the raw record still owned by this synchronous callback.
	raw := info.Packet.Data()
	a.source.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: raw[:1], Metadata: &pipeline.Metadata{Payload: make([]byte, a.metadataBytes)}}, nil, nil, nil)
	return true
}

func TestNativeFiniteMetadataFailureDrainsAcceptedPrefix(t *testing.T) {
	for _, batchSize := range []int{1, 100} {
		t.Run(fmt.Sprint(batchSize), func(t *testing.T) {
			prefix := finiteLocalFrame(t, 17)
			raw := buildTCPPacket(t, 1)
			metadataBytes := int(nativeFinitePayloadCharge(t, prefix)) + 1
			limit := uint64(len(raw.Packet.Data()) + metadataBytes - 1)
			require.GreaterOrEqual(t, limit, nativeFinitePayloadCharge(t, prefix)+uint64(len(raw.Packet.Data())), "accepted prefix can coexist with the next raw holder")
			require.Greater(t, limit, uint64(1+metadataBytes), "derived data and metadata fit individually")
			path := originalRecordFile(t, layers.LinkTypeEthernet, prefix, raw.Packet.Data())
			s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BatchSize: batchSize, BatchTimeout: time.Hour, BatchBuffer: 4, ForwardingPayloadBytes: limit})
			s.SetTCPAssembler(&finiteMetadataPayloadAssembler{source: s, metadataBytes: metadataBytes})
			_, done := finiteLocalStart(t, s)
			batches := finiteLocalCollect(t, s)
			require.ErrorIs(t, finiteLocalResult(t, done), ErrFinitePayloadCoexistence)
			require.Equal(t, []byte{17}, finiteLocalMarkers(t, batches))
			require.Zero(t, s.Stats().BatchChannelDrops)
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestNativeRetainedPayloadRefusalLeavesOriginalAccountingToPublisher(t *testing.T) {
	info := buildUDPPacket(t, 9999, "retained original")
	s := payloadSource(t, 1)
	before := s.Stats()
	require.NotNil(t, before.ForwardingPayloadRefusedPacketProducts)
	require.Zero(t, *before.ForwardingPayloadRefusedPacketProducts)
	released := 0
	err := s.PublishRetainedPacket(info, nil, func(*pipeline.PacketEnvelope) bool { return true }, func() { released++ })
	require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
	require.Equal(t, 1, released)
	require.EqualValues(t, 1, s.localBatchStats().GetForwardingPayloadRefusedPacketProducts())
	require.Zero(t, s.Stats().BatchChannelDrops)
	s.RecordNativeAnalysisLoss("refused retained original", 1)
	require.EqualValues(t, 1, s.Stats().BatchChannelDrops)
	require.EqualValues(t, 1, s.localBatchStats().GetForwardingPayloadRefusedPacketProducts())
	require.Zero(t, *before.ForwardingPayloadRefusedPacketProducts)
}
