//go:build hunter || all

package hunter

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/pacing"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/testutil/manualclock"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHunterForwardingPayloadTypedOmissionAndFullWidth(t *testing.T) {
	for _, request := range []uint64{0, 17, ^uint64(0)} {
		config, err := NormalizeResourceConfig(Config{ForwardingPayloadBytes: request})
		require.NoError(t, err)
		expected := request
		if expected == 0 {
			expected = payloadbudget.DefaultBytes
		}
		require.Equal(t, expected, config.ForwardingPayloadBytes)
	}
}

func TestForwardingPayloadSurvivesRouteRetirementAndCountsSharedArraysOnce(t *testing.T) {
	raw := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	pool := payloadbudget.New(uint64(len(raw)))
	collector := stats.New()
	queue := make(chan *pipeline.PacketBatch, 2)
	owner := &Hunter{forwardingPayloadPool: pool, statsCollector: collector, batchQueue: queue}
	config := forwarding.Config{HunterID: "payload-owner", BatchSize: 2, ExternalProducer: true, DeferAdmission: true, ForwardingPayloadPool: pool}
	firstCtx, firstCancel := context.WithCancel(t.Context())
	first := forwarding.New(config, collector, nil, firstCtx, queue)
	t.Cleanup(func() { firstCancel(); first.Wait(); require.NoError(t, first.Close()) })
	for range 2 {
		full, err := first.AddObservedPacket(&pipeline.PacketEnvelope{Data: raw, LinkType: 1, CaptureTime: time.Unix(123, 456), CaptureLength: len(raw), OriginalLength: len(raw)})
		require.NoError(t, err)
		if full {
			first.SendBatch()
		}
	}
	require.Len(t, queue, 1)
	require.EqualValues(t, len(raw), owner.ForwardingPayloadSnapshot().Bytes)
	require.EqualValues(t, 1, owner.ForwardingPayloadSnapshot().Allocations)
	firstCancel()
	first.Wait()
	require.NoError(t, first.Close())
	require.Len(t, queue, 1, "route retirement keeps successor custody")
	require.EqualValues(t, len(raw), owner.ForwardingPayloadSnapshot().Bytes)

	secondCtx, secondCancel := context.WithCancel(t.Context())
	second := forwarding.New(config, collector, nil, secondCtx, queue)
	t.Cleanup(func() { secondCancel(); second.Wait(); require.NoError(t, second.Close()) })
	stream := &blockedQueuedSelectionStream{queuedSelectionStream: &queuedSelectionStream{ctx: secondCtx, sent: make(chan *data.PacketBatch, 1)}, release: make(chan struct{})}
	second.SetStream(stream)
	second.ReleaseAdmission()
	select {
	case batch := <-stream.sent:
		require.Len(t, batch.Packets, 2)
	case <-time.After(time.Second):
		t.Fatal("replacement route did not send retained batch")
	}
	require.Empty(t, queue)
	require.EqualValues(t, len(raw), owner.ForwardingPayloadSnapshot().Bytes, "dequeued sender still owns the allocation")
	close(stream.release)
	require.Eventually(t, func() bool { return collector.GetForwarded() == 2 && owner.ForwardingPayloadSnapshot().Bytes == 0 }, time.Second, time.Millisecond)
	secondCancel()
	second.Wait()
	require.NoError(t, second.Close())
	close(queue)
	done := make(chan struct{})
	go func() { owner.closeForwardingPayloads(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("final closed-queue cleanup did not return")
	}
	owner.closeForwardingPayloads()
	require.Zero(t, owner.ForwardingPayloadSnapshot().Bytes)
	require.Zero(t, owner.ForwardingPayloadSnapshot().Allocations)
	require.Zero(t, collector.GetDropped())
}

func TestHunterFinalCleanupCountsSharedQueueAndUnsentReplayHeadOnce(t *testing.T) {
	for _, finite := range []bool{false, true} {
		t.Run(map[bool]string{false: "live queue", true: "replay head and queue"}[finite], func(t *testing.T) {
			config := Config{HunterID: "cleanup-edge", ProcessorAddr: "127.0.0.1:55555", BatchQueueSize: 2}
			if finite {
				file, err := os.Create(filepath.Join(t.TempDir(), "input.pcap"))
				require.NoError(t, err)
				require.NoError(t, pcapgo.NewWriter(file).WriteFileHeader(65535, layers.LinkTypeEthernet))
				require.NoError(t, file.Close())
				config.OfflineFiles = []string{file.Name()}
				_, cert, key, _ := eventFixtureTLS(t)
				config.TLSEnabled = true
				config.TLSCAFile, config.TLSCertFile, config.TLSKeyFile = cert, cert, key
			}
			h, err := New(config)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, h.Close()) })

			// Supply selected products at the shared queue's admission boundary.
			// A real reservation and release callback belong to each product.
			var released atomic.Int32
			enqueue := func(count int) {
				t.Helper()
				batch := &pipeline.PacketBatch{}
				for i := range count {
					packet := &pipeline.PacketEnvelope{Data: []byte{byte(i)}, ReleaseRetainedPacket: func() { released.Add(1) }}
					require.NoError(t, packet.ReserveForwardingPayload(h.forwardingPayloadPool))
					batch.Packets = append(batch.Packets, packet)
				}
				h.batchQueue <- batch
			}
			enqueue(2)
			enqueue(3)
			if finite {
				require.NotNil(t, h.bestEffortReplay)
				ctx, cancel := context.WithCancel(t.Context())
				clock := manualclock.New()
				limiter := pacing.New(clock, time.Hour)
				limiter.Admit()
				sender, err := forwarding.NewChecked(forwarding.Config{FiniteReplayQueue: h.bestEffortReplay.queue,
					ExternalProducer: true, DeferAdmission: true, AdmissionLimiter: limiter, Clock: clock}, h.statsCollector, nil, ctx, h.batchQueue)
				require.NoError(t, err)
				join := sync.OnceFunc(func() { cancel(); sender.Wait(); require.NoError(t, sender.Close()) })
				t.Cleanup(join)
				stream := &queuedSelectionStream{ctx: ctx, sent: make(chan *data.PacketBatch, 1)}
				sender.SetStream(stream)
				sender.HandleFlowControl(&data.StreamControl{FlowControl: data.FlowControl_FLOW_SLOW})
				sender.ReleaseAdmission()
				select {
				case <-clock.Scheduled:
				case <-time.After(5 * time.Second):
					t.Fatal("sender did not enter the pacing wait after dequeue")
				}
				join()
				require.Empty(t, stream.sent)
				require.False(t, h.bestEffortReplay.queue.Incomplete(), "a retired sender preserves its unsent head for a successor")
			}
			before := h.statsCollector.ToProto(0)
			require.Zero(t, before.GetRetirementDiscards())
			require.Zero(t, released.Load())
			require.EqualValues(t, 5, before.PacketQueues.ForwardingPayload.ReservedBytes)
			if finite {
				require.EqualValues(t, 1, before.PacketQueues.BatchQueue.Len)
				require.Len(t, before.PacketQueues.Holdings, 1)
				head := before.PacketQueues.Holdings[0]
				require.Equal(t, data.PacketHoldingKind_PACKET_HOLDING_KIND_SENDER, head.Kind)
				require.EqualValues(t, 2, head.PacketProducts)
				require.EqualValues(t, 1, head.BatchSlots)
			} else {
				require.EqualValues(t, 2, before.PacketQueues.BatchQueue.Len)
				require.Empty(t, before.PacketQueues.Holdings)
			}

			// The run defers this cleanup after workers join. Public Close subsequently
			// enters it again, and must leave the final accounting intact.
			h.closeForwardingPayloads()
			if finite {
				require.True(t, h.bestEffortReplay.queue.Incomplete())
			}
			after := h.statsCollector.ToProto(0)
			require.Equal(t, before.CounterEpoch, after.CounterEpoch)
			require.EqualValues(t, 5, after.GetRetirementDiscards())
			require.EqualValues(t, 5, after.GetShutdownDiscardedPacketProducts())
			require.NotNil(t, after.ManagerRetirementDiscardedPacketProducts)
			require.Zero(t, after.GetManagerRetirementDiscardedPacketProducts())
			require.Zero(t, before.GetShutdownDiscardedPacketProducts())
			require.EqualValues(t, 5, after.GetPacketsDropped())
			require.Zero(t, after.GetBatchQueueRefusedPacketProducts())
			require.Zero(t, after.GetSendErrorPacketProducts())
			require.Zero(t, after.GetPacketsForwarded())
			require.Zero(t, after.PacketQueues.BatchQueue.Len)
			require.Empty(t, after.PacketQueues.Holdings)
			require.Zero(t, after.PacketQueues.ForwardingPayload.ReservedBytes)
			require.Zero(t, after.PacketQueues.ForwardingPayload.AllocationGroups)
			require.EqualValues(t, 5, released.Load())
			require.NoError(t, h.Close())
			require.Equal(t, after, h.statsCollector.ToProto(0))
			require.EqualValues(t, 5, released.Load())
			require.Zero(t, before.GetRetirementDiscards(), "the pre-shutdown report is detached")
		})
	}
}
