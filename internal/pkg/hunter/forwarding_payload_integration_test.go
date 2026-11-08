//go:build hunter || all

package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/hunter/forwarding"
	"github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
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
