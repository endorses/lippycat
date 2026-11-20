//go:build hunter || all

package forwarding

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/stretchr/testify/require"
)

type handoffStream struct {
	*recordingStream
	entered chan struct{}
	release chan struct{}
	outcome error
}

func (s *handoffStream) Send(batch *data.PacketBatch) error {
	close(s.entered)
	select {
	case <-s.release:
		return s.outcome
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}

func TestBestEffortForwardedRequiresWholeMessageSuccess(t *testing.T) {
	for _, disk := range []bool{false, true} {
		for _, succeeds := range []bool{false, true} {
			name := map[bool]string{false: "memory", true: "disk"}[disk] + "/" + map[bool]string{false: "failed", true: "successful"}[succeeds]
			t.Run(name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				collector := stats.New()
				queue := make(chan *pipeline.PacketBatch, 1)
				cfg := Config{BatchSize: 1, DeferAdmission: true, SendTimeout: time.Minute}
				if disk {
					cfg.DiskBufferEnabled = true
					cfg.DiskBufferDir = t.TempDir()
					cfg.DiskBufferMaxSize = 1 << 20
				}
				manager := New(cfg, collector, nil, ctx, queue)
				stream := &handoffStream{recordingStream: &recordingStream{ctx: ctx}, entered: make(chan struct{}), release: make(chan struct{}), outcome: errors.New("whole-message send failed")}
				if succeeds {
					stream.outcome = nil
				}
				manager.SetStream(stream)
				t.Cleanup(func() { cancel(); manager.Wait(); require.NoError(t, manager.Close()) })
				batch := &pipeline.PacketBatch{Sequence: 1, Packets: []*pipeline.PacketEnvelope{packet(), packet()}}
				if disk {
					wire, err := grpcadapter.ToPacketBatch(batch)
					require.NoError(t, err)
					require.NoError(t, manager.diskBuffer.Write(wire))
				} else {
					queue <- batch
				}
				manager.ReleaseAdmission()
				awaitSend(t, stream.entered)
				require.Zero(t, collector.GetForwarded(), "dequeue and blocked wire send cannot claim delivery")
				require.Zero(t, collector.GetDropped())
				close(stream.release)
				if succeeds {
					require.Eventually(t, func() bool { return collector.GetForwarded() == 2 }, time.Second, time.Millisecond)
					require.Zero(t, collector.GetDropped())
				} else {
					manager.Wait()
					require.Zero(t, collector.GetForwarded(), "an uncertain remote outcome is not successful handoff")
					require.EqualValues(t, 2, collector.GetDropped())
				}
				cancel()
				manager.Wait()
				require.Zero(t, collector.GetRetirementDiscards(), "handoff result is accounted once")
				require.Zero(t, collector.GetSelectionRevalidationRejectedPacketProducts(), "transport outcomes do not classify selection refusal")
			})
		}
	}
}
