//go:build hunter || all

package forwarding

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/hunter/pacing"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type linkTypeFixedClock struct{}

func (linkTypeFixedClock) Now() time.Time { return time.Unix(100, 0) }
func (linkTypeFixedClock) NewTimer(d time.Duration) pacing.Timer {
	return pacing.RealClock{}.NewTimer(d)
}

func TestSendBatchRejectsWideLinkTypeAndAccountsBestEffortDrop(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	stats := &flowStats{}
	stats.dropped.Store(7)
	manager := New(Config{BatchSize: 1, DeferAdmission: true, Clock: linkTypeFixedClock{}}, stats, nil, ctx, make(chan *pipeline.PacketBatch, 1))
	stream := &recordingStream{ctx: ctx, sent: make(chan struct{}, 1)}
	manager.SetStream(stream)
	t.Cleanup(func() { cancel(); manager.Wait() })

	batch := &pipeline.PacketBatch{Sequence: 1, Packets: []*pipeline.PacketEnvelope{
		{Data: []byte{1}, LinkType: layers.LinkTypeEthernet},
		{Data: []byte{2}, LinkType: layers.LinkType(276)},
	}}
	require.True(t, manager.sendBatch(batch))
	require.Empty(t, stream.sent, "a mixed batch must not partially reach the peer")
	require.EqualValues(t, 9, stats.dropped.Load())
	require.Zero(t, stats.forwarded.Load())
	require.EqualValues(t, 276, batch.Packets[1].LinkType)
	require.Zero(t, manager.consecutiveFailures.Load())
	require.Zero(t, manager.pacer.Remaining(), "a local discard does not consume a send admission")

	batch.Packets[1].LinkType = layers.LinkType(255)
	require.True(t, manager.sendBatch(batch))
	require.Len(t, stream.sent, 1)
	require.EqualValues(t, 2, stats.forwarded.Load())
	require.EqualValues(t, 9, stats.dropped.Load())
	require.Positive(t, manager.pacer.Remaining())
}

func TestBatchSenderContinuesAfterLocalWideLinkDiscard(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	queue := make(chan *pipeline.PacketBatch, 2)
	stats := &flowStats{}
	manager := New(Config{BatchSize: 1, DeferAdmission: true}, stats, nil, ctx, queue)
	stream := &recordingStream{ctx: ctx, sent: make(chan struct{}, 2)}
	manager.SetStream(stream)
	var disconnects atomic.Int32
	manager.SetDisconnectCallback(func() { disconnects.Add(1) })
	t.Cleanup(func() { cancel(); manager.Wait() })
	queue <- &pipeline.PacketBatch{Sequence: 1, Packets: []*pipeline.PacketEnvelope{
		{Data: []byte{1}, LinkType: layers.LinkTypeEthernet},
		{Data: []byte{2}, LinkType: layers.LinkType(276)},
	}}
	queue <- &pipeline.PacketBatch{Sequence: 2, Packets: []*pipeline.PacketEnvelope{
		{Data: []byte{3}, LinkType: layers.LinkTypeEthernet},
	}}
	manager.ReleaseAdmission()
	select {
	case <-stream.sent:
	case <-time.After(time.Second):
		t.Fatal("sender stopped before the following legacy batch reached the stream")
	}
	require.Eventually(t, func() bool { return stats.forwarded.Load() == 1 }, time.Second, time.Millisecond)
	require.EqualValues(t, 2, stats.dropped.Load())
	require.Zero(t, disconnects.Load())
	require.Zero(t, manager.consecutiveFailures.Load())
	stream.mu.Lock()
	sequences := append([]uint64(nil), stream.sequences...)
	stream.mu.Unlock()
	require.Equal(t, []uint64{2}, sequences)
}
