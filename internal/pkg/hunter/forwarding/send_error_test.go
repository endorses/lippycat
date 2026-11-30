//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type sendErrorTestStream struct {
	recordingStream
	err     error
	batches chan *data.PacketBatch
}

func (s *sendErrorTestStream) Send(batch *data.PacketBatch) error {
	s.batches <- proto.Clone(batch).(*data.PacketBatch)
	return s.err
}

func TestSendErrorCountsOnlyProductsPassedToFailedSend(t *testing.T) {
	for _, outcome := range []string{"send error", "empty send error", "partial selection", "success", "missing stream", "local conversion", "partial conversion", "shutdown", "wide peer", "selection", "retirement", "queue refusal", "reliable sink error"} {
		t.Run(outcome, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			collector := hunterstats.New()
			queue := make(chan *pipeline.PacketBatch, 1)
			m := New(Config{DeferAdmission: true, BatchSize: 10}, collector, nil, ctx, queue)
			t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
			stream := &sendErrorTestStream{recordingStream: recordingStream{ctx: ctx}, batches: make(chan *data.PacketBatch, 2)}
			m.SetStream(stream)
			batch := &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet(), packet()}}
			var wantNoStream, wantEncodingError uint64
			wantAttempts, wantErrors, wantDropped := 0, uint64(0), uint64(2)
			switch outcome {
			case "send error", "empty send error":
				stream.err = errors.New("uncertain transport failure")
				wantAttempts, wantErrors = 1, 2
				if outcome == "empty send error" {
					batch.Packets = nil
					wantErrors, wantDropped = 0, 0
				}
			case "success":
				wantAttempts, wantDropped = 1, 0
			case "partial selection":
				stream.err = errors.New("uncertain transport failure")
				m.SetApplicationFilter(&revalidationFilter{})
				batch.Packets = []*pipeline.PacketEnvelope{selectedRevalidationPacket(), selectedRevalidationPacket()}
				batch.Packets[1].LocalSelection.Direct["surviving"] = [32]byte{2}
				wantAttempts, wantErrors = 1, 1
			case "missing stream":
				m.SetStream(nil)
				m.SetApplicationFilter(&revalidationFilter{})
				// The sender discards before it can revalidate either product.
				batch.Packets = []*pipeline.PacketEnvelope{selectedRevalidationPacket(), selectedRevalidationPacket()}
				wantNoStream = 2
			case "local conversion", "partial conversion":
				batch.CreatedAt = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
				wantEncodingError = 2
				if outcome == "partial conversion" {
					m.SetApplicationFilter(&revalidationFilter{})
					batch.Packets = []*pipeline.PacketEnvelope{selectedRevalidationPacket(), selectedRevalidationPacket()}
					batch.Packets[1].LocalSelection.Direct["surviving"] = [32]byte{2}
					wantEncodingError = 1
				}
			case "shutdown":
				m.config.ShutdownCutoff = func() bool { return true }
			case "wide peer":
				batch.Packets[1].LinkType = layers.LinkType(276)
			case "selection":
				m.SetApplicationFilter(&revalidationFilter{})
				batch.Packets = []*pipeline.PacketEnvelope{selectedRevalidationPacket(), selectedRevalidationPacket()}
			case "retirement":
				for _, envelope := range batch.Packets {
					m.AddPacketToBatch(envelope)
				}
				require.NoError(t, m.Close())
			case "queue refusal":
				queue <- &pipeline.PacketBatch{}
				for _, envelope := range batch.Packets {
					m.AddPacketToBatch(envelope)
				}
				m.SendBatch()
			case "reliable sink error":
				m.config.BatchSink = func(*pipeline.PacketBatch) error { return errors.New("retention unavailable") }
				for _, envelope := range batch.Packets {
					m.AddPacketToBatch(envelope)
				}
				m.SendBatch()
				wantDropped = 0
			}
			if outcome != "retirement" && outcome != "queue refusal" && outcome != "reliable sink error" {
				m.sendBatch(batch)
			}
			require.Len(t, stream.batches, wantAttempts)
			if wantAttempts != 0 {
				actual := <-stream.batches
				if stream.err != nil {
					require.Equal(t, wantErrors, uint64(len(actual.Packets)))
				}
			}
			heartbeat := collector.ToProto(0)
			require.NotNil(t, heartbeat.BestEffortNoStreamPacketProducts)
			require.Equal(t, wantNoStream, heartbeat.GetBestEffortNoStreamPacketProducts())
			require.NotNil(t, heartbeat.BestEffortEncodingErrorPacketProducts)
			require.Equal(t, wantEncodingError, heartbeat.GetBestEffortEncodingErrorPacketProducts())
			if outcome == "partial conversion" {
				require.EqualValues(t, 1, heartbeat.GetSelectionRevalidationRejectedPacketProducts())
			}
			if wantNoStream+wantEncodingError != 0 {
				var sealed *pipeline.PacketBatch
				next := New(Config{BatchSink: func(b *pipeline.PacketBatch) error { sealed = b; return nil }}, collector, nil, ctx, nil)
				t.Cleanup(func() { require.NoError(t, next.Close()) })
				next.AddPacketToBatch(packet())
				next.SendBatch()
				require.NotNil(t, sealed)
				wire, err := grpcadapter.ToPacketBatch(sealed)
				require.NoError(t, err)
				require.Equal(t, heartbeat.BestEffortNoStreamPacketProducts, wire.Stats.BestEffortNoStreamPacketProducts)
				require.Equal(t, heartbeat.BestEffortEncodingErrorPacketProducts, wire.Stats.BestEffortEncodingErrorPacketProducts)
				require.Equal(t, heartbeat.CounterEpoch, wire.Stats.CounterEpoch)
				require.Equal(t, heartbeat.BatchChannelDrops, wire.Stats.BatchChannelDrops)
			}
			require.NotNil(t, heartbeat.SendErrorPacketProducts)
			require.Equal(t, wantErrors, heartbeat.GetSendErrorPacketProducts())
			require.NotNil(t, heartbeat.ForwardingRepresentationRefusedPacketProducts)
			if outcome == "wide peer" {
				require.EqualValues(t, 2, heartbeat.GetForwardingRepresentationRefusedPacketProducts())
			} else {
				require.Zero(t, heartbeat.GetForwardingRepresentationRefusedPacketProducts())
			}
			require.Equal(t, wantDropped, heartbeat.PacketsDropped)
			if outcome == "retirement" || outcome == "shutdown" {
				require.EqualValues(t, 2, heartbeat.GetRetirementDiscards())
				require.Zero(t, heartbeat.BatchChannelDrops)
			} else {
				require.Zero(t, heartbeat.GetRetirementDiscards())
			}
		})
	}
}

func TestRepresentationRefusalCountsOnlySurvivingProductsBeforeRPC(t *testing.T) {
	for _, profile := range []string{"wide link type", "original view", "offline provenance"} {
		t.Run(profile, func(t *testing.T) {
			collector := hunterstats.New()
			ctx, cancel := context.WithCancel(t.Context())
			queue := make(chan *pipeline.PacketBatch, 1)
			config := Config{DeferAdmission: true}
			if profile == "offline provenance" {
				config.FiniteReplayQueue = NewFiniteReplayQueue(queue)
				config.ExternalProducer = true
			}
			m, err := NewChecked(config, collector, nil, ctx, queue)
			require.NoError(t, err)
			t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
			stream := &sendErrorTestStream{recordingStream: recordingStream{ctx: ctx}, batches: make(chan *data.PacketBatch, 1)}
			m.SetStream(stream)

			incompatible := selectedRevalidationPacket()
			first, withdrawn := selectedRevalidationPacket(), selectedRevalidationPacket()
			switch profile {
			case "wide link type":
				incompatible.LinkType = layers.LinkType(276)
			case "original view":
				raw := sipPacketInfo(t).Packet.Data()
				incompatible, err = grpcadapter.FromCapturedPacket(&data.CapturedPacket{
					Data: raw, LinkType: uint32(layers.LinkTypeEthernet),
					CaptureLength: uint32(len(raw)), OriginalLength: uint32(len(raw)), PacketViewRecipe: &data.PacketViewRecipe{Version: 1},
				}, pipeline.SourceProvenance{Kind: pipeline.SourceLiveCapture})
				require.NoError(t, err)
			case "offline provenance":
				incompatible = replayQueuePacket(t, 1)
				first = replayQueuePacket(t, 2)
			}
			for _, product := range []*pipeline.PacketEnvelope{first, incompatible} {
				product.LocalSelection = &pipeline.LocalSelectionProof{Direct: pipeline.SelectionTokenSet{"surviving": {2}}}
			}
			m.SetApplicationFilter(&revalidationFilter{})
			before := collector.ToProto(0)
			require.NotNil(t, before.ForwardingRepresentationRefusedPacketProducts)
			require.True(t, m.sendBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{first, withdrawn, incompatible}}))
			require.Empty(t, stream.batches)
			after := collector.ToProto(0)
			require.EqualValues(t, 2, after.GetForwardingRepresentationRefusedPacketProducts())
			require.EqualValues(t, 1, after.GetSelectionRevalidationRejectedPacketProducts())
			require.EqualValues(t, 3, after.BatchChannelDrops)
			require.Equal(t, after.BatchChannelDrops, after.PacketsDropped)
			require.Zero(t, after.GetSendErrorPacketProducts())
			require.Zero(t, after.GetBestEffortNoStreamPacketProducts())
			require.Zero(t, after.GetBestEffortEncodingErrorPacketProducts())
			require.Zero(t, after.GetBatchQueueRefusedPacketProducts())
			require.Nil(t, after.RawDestinationRefusedPacketProducts)
			require.Zero(t, before.GetForwardingRepresentationRefusedPacketProducts())

			// A later producer on the same source carries the sender's observation
			// even when it does not own an RPC itself.
			var sealed *pipeline.PacketBatch
			next, err := NewChecked(Config{BatchSink: func(b *pipeline.PacketBatch) error { sealed = b; return nil }}, collector, nil, ctx, nil)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, next.Close()) })
			next.AddPacketToBatch(packet())
			next.SendBatch()
			require.NotNil(t, sealed)
			wire, err := grpcadapter.ToPacketBatch(sealed)
			require.NoError(t, err)
			require.Equal(t, after.ForwardingRepresentationRefusedPacketProducts, wire.Stats.ForwardingRepresentationRefusedPacketProducts)
			require.Equal(t, after.CounterEpoch, wire.Stats.CounterEpoch)
			require.Equal(t, after.PacketsDropped, wire.Stats.Dropped)
		})
	}
}

func TestSendErrorCancellationAndRouteReplacementKeepRunSnapshot(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := hunterstats.New()
	queue := make(chan *pipeline.PacketBatch, 3)
	old := New(Config{DeferAdmission: true}, collector, nil, ctx, queue)
	blocked := &blockingStream{ctx: ctx, started: make(chan struct{})}
	old.SetStream(blocked)
	t.Cleanup(func() { cancel(); old.Wait(); require.NoError(t, old.Close()) })
	queue <- &pipeline.PacketBatch{Sequence: 1, Packets: []*pipeline.PacketEnvelope{packet(), packet()}}
	queue <- &pipeline.PacketBatch{Sequence: 2, Packets: []*pipeline.PacketEnvelope{packet(), packet(), packet()}}
	initial := collector.ToProto(0)
	old.ReleaseAdmission()
	awaitSend(t, blocked.started)
	cancel()
	old.Wait()
	require.NoError(t, old.Close())
	require.EqualValues(t, 1, blocked.sends.Load())
	settled := collector.ToProto(0)
	require.EqualValues(t, 2, settled.GetSendErrorPacketProducts())
	require.EqualValues(t, 2, settled.BatchChannelDrops)
	require.Zero(t, settled.GetRetirementDiscards(), "a failed Send is not retired again")
	require.Zero(t, initial.GetSendErrorPacketProducts(), "already published snapshots remain unchanged")
	require.Len(t, queue, 1, "successor retains ownership of work not passed to Send")

	nextCtx, cancelNext := context.WithCancel(t.Context())
	next := New(Config{DeferAdmission: true}, collector, nil, nextCtx, queue)
	stream := &sendErrorTestStream{recordingStream: recordingStream{ctx: nextCtx}, batches: make(chan *data.PacketBatch, 3)}
	next.SetStream(stream)
	t.Cleanup(func() { cancelNext(); next.Wait(); require.NoError(t, next.Close()) })
	next.AddPacketToBatch(packet())
	next.SendBatch()
	next.ReleaseAdmission()
	var latest *data.PacketBatch
	for range 2 {
		select {
		case latest = <-stream.batches:
		case <-time.After(time.Second):
			t.Fatal("replacement sender did not hand off queued work")
		}
	}
	require.NotNil(t, latest.Stats)
	require.NotNil(t, latest.Stats.SendErrorPacketProducts)
	require.Equal(t, settled.GetSendErrorPacketProducts(), latest.Stats.GetSendErrorPacketProducts())
	require.Equal(t, settled.CounterEpoch, latest.Stats.CounterEpoch)
	require.Equal(t, settled.BatchChannelDrops, latest.Stats.BatchChannelDrops)
	require.Equal(t, settled.PacketsDropped, latest.Stats.Dropped)
	require.Eventually(t, func() bool { return collector.GetForwarded() == 4 }, time.Second, time.Millisecond)
	require.EqualValues(t, 2, collector.GetSendErrorPacketProducts())
	require.Equal(t, settled.CounterEpoch, collector.ToProto(0).CounterEpoch)
}

func TestSendErrorLegacyCollectorFallbackRemainsUnavailable(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	legacy := &flowStats{}
	queue := make(chan *pipeline.PacketBatch, 1)
	m := New(Config{DeferAdmission: true}, legacy, nil, ctx, queue)
	stream := &sendErrorTestStream{recordingStream: recordingStream{ctx: ctx}, err: errors.New("send failure"), batches: make(chan *data.PacketBatch, 1)}
	m.SetStream(stream)
	t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
	require.False(t, m.sendBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet()}}))
	badTime := &pipeline.PacketBatch{CreatedAt: time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC), Packets: []*pipeline.PacketEnvelope{packet(), packet()}}
	require.False(t, m.sendBatch(badTime))
	m.SetStream(nil)
	require.True(t, m.sendBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet()}}))
	require.EqualValues(t, 4, legacy.dropped.Load())
	m.AddPacketToBatch(packet())
	m.SendBatch()
	batch := <-queue
	require.False(t, batch.Stats.BestEffortNoStreamPacketProductsKnown)
	require.False(t, batch.Stats.BestEffortEncodingErrorPacketProductsKnown)
	require.False(t, batch.Stats.SendErrorPacketProductsKnown)
	require.Zero(t, batch.Stats.SendErrorPacketProducts)
}

type retiredReplayStream struct{ finiteReplayStream }

func (*retiredReplayStream) SendReplayBatch(*data.PacketBatch, func()) error {
	return ErrReplayTransportRetired
}

func TestPreSendDropsSeparateFiniteReplayValidationFromTransfer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := hunterstats.New()
	queue := NewFiniteReplayQueue(make(chan *pipeline.PacketBatch, 1))
	m := New(Config{FiniteReplayQueue: queue, ExternalProducer: true, DeferAdmission: true}, collector, nil, ctx, queue.batches)
	t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
	stream := &retiredReplayStream{finiteReplayStream{recordingStream: recordingStream{ctx: ctx}, version: packetwire.OfflineProvenanceVersion, batches: make(chan *data.PacketBatch, 1)}}
	m.SetStream(stream)
	batch := &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{replayQueuePacket(t, 1), replayQueuePacket(t, 2)}}
	require.False(t, m.sendBatch(batch))
	pending := queue.takePending()
	require.Same(t, batch, pending)
	defer releasePayloads(pending.Packets)
	require.Empty(t, stream.batches)
	heartbeat := collector.ToProto(0)
	require.Zero(t, heartbeat.GetBestEffortNoStreamPacketProducts())
	require.Zero(t, heartbeat.GetBestEffortEncodingErrorPacketProducts())
	require.Zero(t, heartbeat.GetSendErrorPacketProducts())
	require.Zero(t, heartbeat.PacketsDropped)

	// A different batch lacking required file provenance fails local validation
	// on the same capable stream, before reaching its replay handoff.
	require.False(t, m.sendBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet(), packet()}}))
	require.Nil(t, queue.takePending())
	require.Empty(t, stream.batches)
	heartbeat = collector.ToProto(0)
	require.EqualValues(t, 2, heartbeat.GetBestEffortEncodingErrorPacketProducts())
	require.Equal(t, heartbeat.GetBestEffortEncodingErrorPacketProducts(), heartbeat.PacketsDropped)
	require.Zero(t, heartbeat.GetForwardingRepresentationRefusedPacketProducts())
	require.Zero(t, heartbeat.GetSendErrorPacketProducts())
}
