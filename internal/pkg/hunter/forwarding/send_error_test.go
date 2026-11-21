//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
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
	for _, outcome := range []string{"send error", "empty send error", "partial selection", "success", "missing stream", "local conversion", "wide peer", "selection", "retirement", "queue refusal", "reliable sink error"} {
		t.Run(outcome, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			collector := hunterstats.New()
			queue := make(chan *pipeline.PacketBatch, 1)
			m := New(Config{DeferAdmission: true, BatchSize: 10}, collector, nil, ctx, queue)
			t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
			stream := &sendErrorTestStream{recordingStream: recordingStream{ctx: ctx}, batches: make(chan *data.PacketBatch, 2)}
			m.SetStream(stream)
			batch := &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet(), packet()}}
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
			case "local conversion":
				batch.CreatedAt = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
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
			require.NotNil(t, heartbeat.SendErrorPacketProducts)
			require.Equal(t, wantErrors, heartbeat.GetSendErrorPacketProducts())
			require.Equal(t, wantDropped, heartbeat.PacketsDropped)
			if outcome == "retirement" {
				require.EqualValues(t, 2, heartbeat.GetRetirementDiscards())
				require.Zero(t, heartbeat.BatchChannelDrops)
			} else {
				require.Zero(t, heartbeat.GetRetirementDiscards())
			}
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
	require.EqualValues(t, 1, legacy.dropped.Load())
	m.AddPacketToBatch(packet())
	m.SendBatch()
	batch := <-queue
	require.False(t, batch.Stats.SendErrorPacketProductsKnown)
	require.Zero(t, batch.Stats.SendErrorPacketProducts)
}
