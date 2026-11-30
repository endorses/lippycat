//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"sync"
	"testing"
)

func TestBestEffortHandoffActualSendSuccessOnly(t *testing.T) {
	for _, outcome := range []string{"success", "partial", "empty", "error", "missing", "shutdown"} {
		t.Run(outcome, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			c := stats.New()
			m := New(Config{DeferAdmission: true}, c, nil, ctx, make(chan *pipeline.PacketBatch, 1))
			t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
			stream := &sendErrorTestStream{recordingStream: recordingStream{ctx: ctx}, batches: make(chan *data.PacketBatch, 1)}
			m.SetStream(stream)
			before := c.ToProto(0)
			require.NotNil(t, before.BestEffortHandedOffPacketProducts)
			batch := &pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet(), packet()}}
			want := uint64(0)
			switch outcome {
			case "success":
				want = 2
			case "partial":
				m.SetApplicationFilter(&revalidationFilter{})
				batch.Packets = []*pipeline.PacketEnvelope{selectedRevalidationPacket(), selectedRevalidationPacket()}
				batch.Packets[1].LocalSelection.Direct["surviving"] = [32]byte{2}
				want = 1
			case "empty":
				batch.Packets = nil
			case "error":
				stream.err = errors.New("uncertain")
			case "missing":
				m.SetStream(nil)
			case "shutdown":
				m.config.SendAllowed = func() bool { return false }
			}
			m.sendBatch(batch)
			got := c.ToProto(0)
			require.Equal(t, want, got.GetBestEffortHandedOffPacketProducts())
			require.Equal(t, want, got.PacketsForwarded)
			require.Zero(t, before.GetBestEffortHandedOffPacketProducts(), "published snapshots cannot be retrofitted")
			if outcome == "success" {
				m.AddPacketToBatch(packet())
				m.SendBatch()
				sealed := <-m.batchQueue
				require.True(t, sealed.Stats.BestEffortHandedOffPacketProductsKnown)
				require.Equal(t, want, sealed.Stats.BestEffortHandedOffPacketProducts)
				releasePayloads(sealed.Packets)
			}
		})
	}
}

func TestBestEffortHandoffAbsentWithoutBestEffortSender(t *testing.T) {
	for _, kind := range []string{"native sink", "reliable"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			c := stats.New()
			cfg := Config{DeferAdmission: true}
			if kind == "native sink" {
				cfg.BatchSink = func(*pipeline.PacketBatch) error { return nil }
			} else {
				cfg.DurableSendNext = func(context.Context, data.DataService_StreamPacketsClient, func(context.Context) error) (uint64, error) {
					return 0, nil
				}
			}
			m := New(cfg, c, nil, ctx, make(chan *pipeline.PacketBatch, 1))
			t.Cleanup(func() { cancel(); m.Wait(); require.NoError(t, m.Close()) })
			heartbeat := c.ToProto(0)
			require.Nil(t, heartbeat.BestEffortNoStreamPacketProducts)
			require.Nil(t, heartbeat.BestEffortEncodingErrorPacketProducts)
			require.Nil(t, heartbeat.BestEffortHandedOffPacketProducts)
			require.Nil(t, heartbeat.ForwardingRepresentationRefusedPacketProducts)
		})
	}
}

type handoffBarrierStream struct {
	recordingStream
	entered chan struct{}
	release chan struct{}
}

func (s *handoffBarrierStream) Send(*data.PacketBatch) error {
	close(s.entered)
	<-s.release
	return nil
}

func TestBestEffortHandoffWaitsForActualSuccessAndSurvivesReplacement(t *testing.T) {
	c := stats.New()
	ctx, cancel := context.WithCancel(t.Context())
	m := New(Config{DeferAdmission: true}, c, nil, ctx, make(chan *pipeline.PacketBatch, 1))
	blocked := &handoffBarrierStream{recordingStream: recordingStream{ctx: ctx}, entered: make(chan struct{}), release: make(chan struct{})}
	m.SetStream(blocked)
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(blocked.release) }) }
	joined := make(chan bool, 1)
	completed := make(chan struct{})
	go func() {
		defer close(completed)
		joined <- m.sendBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet(), packet()}})
	}()
	t.Cleanup(func() { unblock(); <-completed; cancel(); m.Wait(); require.NoError(t, m.Close()) })
	<-blocked.entered
	before := c.ToProto(0)
	require.Zero(t, before.GetBestEffortHandedOffPacketProducts())
	require.Zero(t, before.PacketsForwarded)
	unblock()
	require.True(t, <-joined)
	require.EqualValues(t, 2, c.ToProto(0).GetBestEffortHandedOffPacketProducts())
	cancel()
	m.Wait()
	require.NoError(t, m.Close())
	nextCtx, nextCancel := context.WithCancel(t.Context())
	next := New(Config{DeferAdmission: true}, c, nil, nextCtx, make(chan *pipeline.PacketBatch, 1))
	t.Cleanup(func() { nextCancel(); next.Wait(); require.NoError(t, next.Close()) })
	next.SetStream(&sendErrorTestStream{recordingStream: recordingStream{ctx: nextCtx}, batches: make(chan *data.PacketBatch, 2)})
	for range 2 {
		require.True(t, next.sendBatch(&pipeline.PacketBatch{Packets: []*pipeline.PacketEnvelope{packet()}}))
	}
	after := c.ToProto(0)
	require.EqualValues(t, 4, after.GetBestEffortHandedOffPacketProducts())
	require.Zero(t, after.GetSelectedPacketProducts(), "transmitting already-formed batches must not increment the producer counter")
	require.EqualValues(t, 4, after.PacketsForwarded)
	require.Equal(t, before.CounterEpoch, after.CounterEpoch)
	require.Zero(t, before.GetBestEffortHandedOffPacketProducts())
}
