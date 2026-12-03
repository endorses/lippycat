package source

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/pkg/radius"
	"github.com/stretchr/testify/require"
)

func localBudgetMetadata() *data.PacketMetadata {
	return &data.PacketMetadata{Protocol: "DNS", SrcIp: "192.0.2.1", DstIp: "192.0.2.2", Transport: "udp", Info: strings.Repeat("selected", 8), Details: map[string]string{"answer": strings.Repeat("bounded", 8)}, Dns: &data.DNSMetadata{QueryName: "example.test"}}
}

func localMetadataCost(t *testing.T, metadata *data.PacketMetadata) uint64 {
	t.Helper()
	bytes, err := grpcadapter.MetadataReservationBytes(metadata)
	require.NoError(t, err)
	return bytes
}

func TestLocalMetadataPreparationSharesPoolThroughConsumer(t *testing.T) {
	s := payloadSource(t, 1<<20)
	info := buildUDPPacket(t, 9999, "original")
	wire := convertPacketInfo(info)
	wire.Metadata = localBudgetMetadata()
	cost := localMetadataCost(t, wire.Metadata)
	inputInfo := wire.Metadata.Info
	envelope, err := s.normalizeObservedLocalPacket(wire, info)
	require.NoError(t, err)
	require.Equal(t, cost, s.ForwardingPayloadSnapshot().Bytes)
	observed := s.forwardingPayloadPool.ReservationSnapshot()
	require.EqualValues(t, len(envelope.Metadata.Payload), observed.BackingBytes)
	require.Equal(t, cost-observed.BackingBytes, observed.MetadataBytes)
	require.Zero(t, observed.DiskCreditBytes)
	require.NotSame(t, unsafe.StringData(inputInfo), unsafe.StringData(envelope.Metadata.Info))
	wire.Metadata.Info, wire.Metadata.Details["answer"] = "changed", "changed"
	require.Equal(t, inputInfo, envelope.Metadata.Info)
	require.Equal(t, strings.Repeat("bounded", 8), envelope.Metadata.Details["answer"])
	released := 0
	envelope.ReleaseRetainedPacket = func() { released++ }
	s.appendEnvelopeDirect(envelope, nil, nil, nil)
	batch := <-s.Batches()
	require.Equal(t, cost+uint64(len(envelope.Data)), s.ForwardingPayloadSnapshot().Bytes, "queue admission shares the already encoded allocation")
	batch.RunAfterProcess()
	batch.RunAfterProcess()
	require.Equal(t, 1, released)
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	require.Zero(t, s.forwardingPayloadPool.ReservationSnapshot().MetadataBytes)
}

func TestLocalMetadataPreparationRefusalReplacementAndLegacy(t *testing.T) {
	metadata := localBudgetMetadata()
	cost := localMetadataCost(t, metadata)
	t.Run("refusal", func(t *testing.T) {
		s := payloadSource(t, cost-1)
		info := buildUDPPacket(t, 9999, "original")
		wire := convertPacketInfo(info)
		wire.Metadata = metadata
		envelope, err := s.normalizeObservedLocalPacket(wire, info)
		require.ErrorIs(t, err, payloadbudget.ErrTooLarge)
		require.Nil(t, envelope)
		require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	})
	t.Run("replacement coexistence", func(t *testing.T) {
		s := payloadSource(t, 2*cost-1)
		envelope := &pipeline.PacketEnvelope{}
		require.NoError(t, s.setPacketMetadata(envelope, metadata))
		first := envelope.Metadata
		require.ErrorIs(t, s.setPacketMetadata(envelope, metadata), payloadbudget.ErrFull)
		require.Same(t, first, envelope.Metadata)
		require.Equal(t, cost, s.ForwardingPayloadSnapshot().Bytes)
		envelope.ReleaseForwardingPayload()
		require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	})
	t.Run("nil legacy owner", func(t *testing.T) {
		s := payloadSource(t, 1)
		s.forwardingPayloadPool = nil
		envelope := &pipeline.PacketEnvelope{}
		require.NoError(t, s.setPacketMetadata(envelope, metadata))
		require.Equal(t, metadata.Info, envelope.Metadata.Info)
		require.NotSame(t, unsafe.StringData(metadata.Info), unsafe.StringData(envelope.Metadata.Info))
		require.Zero(t, envelope.PreparedMetadataReservationBytes())
		envelope.ReleaseForwardingPayload()
	})
}

func TestNativeMetadataInitialSelectionRefusalReleasesPreparation(t *testing.T) {
	s := payloadSource(t, 1<<20)
	s.config.ProtocolMode = "tls"
	var released atomic.Uint32
	err := s.PublishRetainedPacket(buildTCPPacket(t, 1), localBudgetMetadata(), func(*pipeline.PacketEnvelope) bool { return false }, func() { released.Add(1) })
	require.ErrorIs(t, err, ErrRetainedSelectionRejected)
	require.EqualValues(t, 1, released.Load())
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	require.Empty(t, s.Batches())
}

func TestFiniteMetadataPreparationChecksRawAndOldNewCoexistence(t *testing.T) {
	metadata := localBudgetMetadata()
	cost := localMetadataCost(t, metadata)
	for _, replacement := range []bool{false, true} {
		t.Run(map[bool]string{false: "raw plus new", true: "raw plus old plus new"}[replacement], func(t *testing.T) {
			limit := uint64(8) + cost - 1
			if replacement {
				limit += cost
			}
			s := payloadSource(t, limit)
			s.config.OfflineFiles = []string{"finite"}
			raw := finitePayloadPacket(8)
			require.NoError(t, s.finitePayload.acquire(t.Context(), raw))
			envelope := &pipeline.PacketEnvelope{Data: raw.Packet.Data()[:4]}
			if replacement {
				require.NoError(t, s.setPacketMetadata(envelope, metadata))
			}
			old := envelope.Metadata
			require.ErrorIs(t, s.setPacketMetadata(envelope, metadata), ErrFinitePayloadCoexistence)
			if old == nil {
				require.Nil(t, envelope.Metadata)
			} else {
				require.Same(t, old, envelope.Metadata)
			}
			want := uint64(8)
			if replacement {
				want += cost
			}
			require.Equal(t, want, s.ForwardingPayloadSnapshot().Bytes)
			require.NoError(t, s.ctx.Err(), "impossibility is explicit, without a timeout needed to break its own dependency")
			require.True(t, s.finitePayloadFailed.Load())
			envelope.ReleaseForwardingPayload()
			s.finitePayload.release()
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestFiniteMetadataPreparationFlushesAndRechecksRawHolder(t *testing.T) {
	for _, changeHolder := range []bool{false, true} {
		t.Run(map[bool]string{false: "consumer releases predecessor", true: "new raw holder"}[changeHolder], func(t *testing.T) {
			metadata := localBudgetMetadata()
			cost := localMetadataCost(t, metadata)
			limit := cost + 4
			s := payloadSource(t, limit)
			s.config.OfflineFiles, s.config.BatchSize = []string{"finite"}, 100
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			s.ctx = ctx
			backing := make([]byte, limit)
			s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: backing}, nil, nil, nil)
			envelope := &pipeline.PacketEnvelope{Data: make([]byte, 4)}
			done := make(chan error, 1)
			go func() { done <- s.setPacketMetadata(envelope, metadata) }()
			var prior *PacketBatch
			select {
			case prior = <-s.Batches():
			case <-ctx.Done():
				t.Fatal("metadata wait did not publish its partial predecessor")
			}
			require.Zero(t, s.forwardingPayloadPool.ReservationSnapshot().MetadataBytes, "no normalization allocation before admission")
			if changeHolder {
				info := finitePayloadPacket(int(limit))
				// Reuse the predecessor's actual admitted backing. No pool release
				// occurs; only the raw-holder notification can wake this waiter.
				info.Packet = prior.Envelopes[0].Packet()
				require.NoError(t, s.finitePayload.acquire(ctx, info))
				require.ErrorIs(t, <-done, ErrFinitePayloadCoexistence)
				s.finitePayload.release()
				prior.RunAfterProcess()
			} else {
				prior.RunAfterProcess()
				require.NoError(t, <-done)
				s.appendEnvelopeDirect(envelope, nil, nil, nil)
				s.sendBatch()
				(<-s.Batches()).RunAfterProcess()
			}
			require.NoError(t, ctx.Err())
			envelope.ReleaseForwardingPayload()
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestNativeFiniteMetadataPublicationOwnsUntilConsumer(t *testing.T) {
	at := time.Unix(100, 0).UTC()
	metadata := localBudgetMetadata()
	limit := uint64(len(finiteLocalFrame(t, 0))) + localMetadataCost(t, metadata)
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "tls", OfflineFiles: []string{finiteLocalFile(t, false, at)}, BatchSize: 100, BatchTimeout: time.Hour, ForwardingPayloadBytes: limit})
	var released atomic.Uint32
	publication := make(chan error, 1)
	require.NoError(t, s.SetNativePacketProcessor(&nativeSourceOwner{process: func(info capture.PacketInfo) bool {
		publication <- s.PublishRetainedPacket(info, metadata, func(*pipeline.PacketEnvelope) bool { return true }, func() { released.Add(1) })
		return false
	}}))
	_, done := finiteLocalStart(t, s)
	require.NoError(t, <-publication)
	require.NoError(t, finiteLocalResult(t, done))
	require.Equal(t, limit, s.ForwardingPayloadSnapshot().Bytes)
	require.Zero(t, released.Load())
	batch := <-s.Batches()
	require.Len(t, batch.Envelopes, 1)
	require.Equal(t, at, batch.Envelopes[0].CaptureTime)
	batch.RunAfterProcess()
	batch.RunAfterProcess()
	require.EqualValues(t, 1, released.Load())
	require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
}

func TestLocalMetadataRefusalCountsAtTerminalPublication(t *testing.T) {
	info := buildUDPPacket(t, 9999, "observed")
	metadata := localBudgetMetadata()
	for _, tc := range []struct {
		name     string
		capacity bool
	}{{"full", true}, {"too large", true}, {"invalid protobuf", false}, {"closed", false}, {"canceled", false}, {"finite coexistence", true}} {
		t.Run(tc.name, func(t *testing.T) {
			limit := localMetadataCost(t, metadata)
			if tc.name == "too large" {
				limit--
			}
			s := payloadSource(t, limit)
			selected := func(*pipeline.PacketEnvelope) bool { return true }
			value := metadata
			before := s.Stats()
			require.NotNil(t, before.ForwardingMetadataRefusedPacketProducts)
			require.NotNil(t, before.ForwardingMetadataEncodingErrorPacketProducts)
			switch tc.name {
			case "full":
				hold, err := s.forwardingPayloadPool.TryCredit(1)
				require.NoError(t, err)
				defer hold.Close()
			case "invalid protobuf":
				value = &data.PacketMetadata{Protocol: string([]byte{0xff})}
			case "closed":
				s.forwardingPayloadPool.CloseAdmission()
			case "canceled":
				s.config.OfflineFiles = []string{"file"}
				ctx, cancel := context.WithCancel(t.Context())
				cancel()
				s.ctx = ctx
			case "finite coexistence":
				s.config.OfflineFiles = []string{"file"}
			}
			releases := 0
			err := s.PublishRetainedPacket(info, value, selected, func() { releases++ })
			require.Error(t, err)
			require.Equal(t, 1, releases)
			require.Equal(t, tc.capacity, errors.Is(err, grpcadapter.ErrMetadataCapacity))
			invalid := tc.name == "invalid protobuf"
			require.Equal(t, invalid, errors.Is(err, grpcadapter.ErrMetadataEncoding))
			after := s.localBatchStats()
			require.NotNil(t, after.ForwardingMetadataEncodingErrorPacketProducts)
			if invalid {
				require.EqualValues(t, 1, *after.ForwardingMetadataEncodingErrorPacketProducts)
			} else {
				require.Zero(t, *after.ForwardingMetadataEncodingErrorPacketProducts)
			}
			require.Zero(t, *before.ForwardingMetadataEncodingErrorPacketProducts)
			var want uint64
			if tc.capacity {
				want = 1
			}
			require.Equal(t, want, after.GetForwardingMetadataRefusedPacketProducts())
			require.Zero(t, after.GetForwardingPayloadRefusedPacketProducts())
			require.Zero(t, after.BatchChannelDrops, "the parser owns any original-loss count")
			require.Zero(t, *before.ForwardingMetadataRefusedPacketProducts)
			if tc.name == "finite coexistence" {
				require.True(t, s.finitePayloadFailed.Load())
			}
		})
	}
	t.Run("encoding saturation without a byte owner", func(t *testing.T) {
		s := payloadSource(t, 0)
		s.forwardingPayloadPool = nil
		before := s.Stats()
		require.Nil(t, before.ForwardingMetadataRefusedPacketProducts)
		require.NotNil(t, before.ForwardingMetadataEncodingErrorPacketProducts)
		require.Zero(t, *before.ForwardingMetadataEncodingErrorPacketProducts)
		s.stats.forwardingMetadataEncodingErrors.Store(math.MaxUint64)
		invalid := &data.PacketMetadata{Protocol: string([]byte{0xff})}
		err := s.PublishRetainedPacket(info, invalid, func(*pipeline.PacketEnvelope) bool { return true }, nil)
		require.ErrorIs(t, err, grpcadapter.ErrMetadataEncoding)
		after := s.localBatchStats()
		require.Equal(t, uint64(math.MaxUint64), *after.ForwardingMetadataEncodingErrorPacketProducts)
		require.True(t, after.GetCountersSaturated())
		require.Equal(t, before.CounterEpoch, after.CounterEpoch)
		require.Zero(t, after.BatchChannelDrops)
	})
	t.Run("ordinary capture and sealed batch", func(t *testing.T) {
		s := payloadSource(t, 1<<16)
		hold, err := s.forwardingPayloadPool.TryCredit(s.ForwardingPayloadSnapshot().Limit)
		require.NoError(t, err)
		defer hold.Close()
		s.processCapturedPacket(info, nil)
		require.EqualValues(t, 1, s.Stats().BatchChannelDrops)
		require.EqualValues(t, 1, s.localBatchStats().GetForwardingMetadataRefusedPacketProducts())
		hold.Close()
		s.processCapturedPacket(info, nil)
		batch := <-s.Batches()
		require.EqualValues(t, 1, batch.Stats.GetForwardingMetadataRefusedPacketProducts())
		require.EqualValues(t, 1, batch.Stats.BatchChannelDrops)
		batch.RunAfterProcess()
		require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
	})
}

func TestFiniteRetainedMetadataWaitDoesNotCountCapacityRefusal(t *testing.T) {
	for _, cancelDuringWait := range []bool{false, true} {
		t.Run(map[bool]string{false: "resumed", true: "canceled"}[cancelDuringWait], func(t *testing.T) {
			info := buildUDPPacket(t, 9999, "observed")
			value := localBudgetMetadata()
			limit := localMetadataCost(t, value) + uint64(len(info.Packet.Data()))
			s := payloadSource(t, limit)
			s.config.OfflineFiles = []string{"file"}
			s.config.BatchSize = 100
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			s.ctx = ctx
			s.appendEnvelopeDirect(&pipeline.PacketEnvelope{Data: make([]byte, limit)}, nil, nil, nil)
			var releases atomic.Uint32
			done := make(chan error, 1)
			go func() {
				done <- s.PublishRetainedPacket(info, value, func(*pipeline.PacketEnvelope) bool { return true }, func() { releases.Add(1) })
			}()
			select {
			case prior := <-s.Batches():
				require.Zero(t, prior.Stats.GetForwardingMetadataRefusedPacketProducts())
				if cancelDuringWait {
					cancel()
					require.ErrorIs(t, <-done, context.Canceled)
					prior.RunAfterProcess()
				} else {
					prior.RunAfterProcess()
					require.NoError(t, <-done)
					s.sendBatch()
					(<-s.Batches()).RunAfterProcess()
				}
			case <-ctx.Done():
				t.Fatal("metadata waiter did not flush its predecessor")
			}
			require.EqualValues(t, 1, releases.Load())
			require.Zero(t, s.localBatchStats().GetForwardingMetadataRefusedPacketProducts())
			require.Zero(t, s.localBatchStats().GetForwardingPayloadRefusedPacketProducts())
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestFiniteFilterAttributionCoexistsWithRawAndSurvivesConsumerProjection(t *testing.T) {
	const id = "target"
	descriptor := uint64(unsafe.Sizeof(""))
	raw := finitePayloadPacket(8)
	proof := &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet{id: {1}}}
	needed := 8 + proof.RetainedBytes() + 2*descriptor
	for _, exact := range []bool{false, true} {
		t.Run(map[bool]string{false: "one byte short", true: "exact"}[exact], func(t *testing.T) {
			limit := needed
			if !exact {
				limit--
			}
			s := payloadSource(t, limit)
			s.config.OfflineFiles = []string{"finite"}
			require.NoError(t, s.finitePayload.acquire(t.Context(), raw))
			envelope := &pipeline.PacketEnvelope{Data: raw.Packet.Data()[:4], LocalSelection: proof, MatchedFilterIDs: []string{id}, DirectMatchedFilterIDs: []string{id}}
			if !exact {
				// The finite coexistence preview includes overlapping raw backing
				// once and both independent ID descriptors.
				amount, costErr := s.finiteForwardingRequirement(envelope, 0)
				require.NoError(t, costErr)
				require.Equal(t, needed, amount)
				err := s.appendEnvelopeDirectChecked(envelope, nil, nil, nil, true)
				require.ErrorIs(t, err, ErrFinitePayloadCoexistence)
				require.Empty(t, s.Batches())
			} else {
				checks := 0
				check := func(p *pipeline.PacketEnvelope) bool {
					checks++
					if checks == 2 {
						p.MatchedFilterIDs, p.DirectMatchedFilterIDs = nil, nil
					}
					return true
				}
				require.NoError(t, s.appendEnvelopeDirectChecked(envelope, nil, nil, check, true))
				s.sendBatch()
				batch := <-s.Batches()
				require.Equal(t, needed, s.ForwardingPayloadSnapshot().Bytes)
				batch.RunBeforeProcess()
				require.Len(t, batch.Envelopes, 1)
				require.Nil(t, batch.Envelopes[0].MatchedFilterIDs)
				require.Equal(t, needed-2*descriptor, s.ForwardingPayloadSnapshot().Bytes)
				batch.RunAfterProcess()
			}
			s.finitePayload.release()
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestFiniteRADIUSObservationCoexistsWithAliasedRaw(t *testing.T) {
	raw := finitePayloadPacket(8)
	data := raw.Packet.Data()[:4]
	o := &radius.Observation{Packet: data, Message: &radius.Message{Raw: data}}
	cost, ok := o.RetainedCloneSize()
	require.True(t, ok)
	// The full eight-byte raw holder also funds the observation's four-byte
	// packet view. The separately owned message copy still consumes four bytes.
	needed := 8 + cost - uint64(len(o.Packet))
	for _, exact := range []bool{false, true} {
		t.Run(map[bool]string{false: "one byte short", true: "exact"}[exact], func(t *testing.T) {
			limit := needed
			if !exact {
				limit--
			}
			s := payloadSource(t, limit)
			s.config.OfflineFiles = []string{"finite"}
			require.NoError(t, s.finitePayload.acquire(t.Context(), raw))
			e := &pipeline.PacketEnvelope{Data: data, RADIUS: o}
			amount, err := s.finiteForwardingRequirement(e, 0)
			require.NoError(t, err)
			require.Equal(t, needed, amount)
			err = s.appendEnvelopeDirectChecked(e, nil, nil, nil, true)
			if exact {
				require.NoError(t, err)
				s.sendBatch()
				b := <-s.Batches()
				b.RunBeforeProcess()
				require.Len(t, b.Envelopes, 1)
				require.Same(t, &o.Packet[0], &b.Envelopes[0].RADIUS.Packet[0])
				require.NotSame(t, &o.Message.Raw[0], &b.Envelopes[0].RADIUS.Message.Raw[0])
				require.EqualValues(t, needed, s.ForwardingPayloadSnapshot().Bytes)
				b.RunAfterProcess()
			} else {
				require.ErrorIs(t, err, ErrFinitePayloadCoexistence)
				require.Empty(t, s.Batches())
			}
			s.finitePayload.release()
			require.Zero(t, s.ForwardingPayloadSnapshot().Bytes)
		})
	}
}
