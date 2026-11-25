//go:build hunter || all

package forwarding

import (
	"context"
	"github.com/endorses/lippycat/api/gen/data"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
	"sync"
	"testing"
)

type holdingBlockedStream struct {
	recordingStream
	entered chan struct{}
	release chan struct{}
}

func (s *holdingBlockedStream) Send(*data.PacketBatch) error {
	close(s.entered)
	<-s.release
	return nil
}
func holdingRole(r *packetqueuetelemetry.HoldingRegistry, kind data.PacketHoldingKind) *packetqueuetelemetry.Holding {
	snapshot, _ := r.Snapshot()
	for _, h := range snapshot {
		if h.Kind == kind {
			return h
		}
	}
	return nil
}
func TestStagingAndBlockedSenderHoldingsNeverSumSharedBytes(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	collector := hunterstats.New()
	pool := payloadbudget.New(1024)
	queue := make(chan *pipeline.PacketBatch, 1)
	m := New(Config{BatchSize: 2, DeferAdmission: true, ForwardingPayloadPool: pool}, collector, nil, ctx, queue)
	stream := &holdingBlockedStream{recordingStream: recordingStream{ctx: ctx}, entered: make(chan struct{}), release: make(chan struct{})}
	m.SetStream(stream)
	filter := &revalidationFilter{}
	filter.current.Store(true)
	m.SetApplicationFilter(filter)
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(stream.release) }) }
	t.Cleanup(func() { cancel(); release(); m.Wait(); require.NoError(t, m.Close()) })
	raw := packet().Data
	for i := range 2 {
		envelope := selectedRevalidationPacket()
		envelope.Data = raw
		if i == 1 {
			envelope.LocalSelection.Direct["surviving"] = [32]byte{2}
		}
		require.Equal(t, i == 1, m.AddPacketToBatch(envelope))
	}
	staging := holdingRole(collector.HoldingRegistry(), 1)
	require.EqualValues(t, 2, staging.PacketProducts)
	require.EqualValues(t, 2, *staging.PacketCapacity)
	m.SendBatch()
	require.Zero(t, holdingRole(collector.HoldingRegistry(), 1).PacketProducts)
	require.Zero(t, holdingRole(collector.HoldingRegistry(), 2).BatchSlots)
	filter.current.Store(false)
	m.ReleaseAdmission()
	<-stream.entered
	sender := holdingRole(collector.HoldingRegistry(), 2)
	require.EqualValues(t, 1, sender.PacketProducts, "actual retained slice shrank at final selection admission")
	require.EqualValues(t, 1, sender.BatchSlots)
	require.EqualValues(t, 1, *sender.BatchCapacity)
	require.Nil(t, sender.PacketCapacity)
	require.Positive(t, pool.ReservationSnapshot().BackingBytes)
	release()
	cancel()
	m.Wait()
	require.Nil(t, holdingRole(collector.HoldingRegistry(), 2))
	require.NoError(t, m.Close())
	require.Nil(t, holdingRole(collector.HoldingRegistry(), 1))
	require.Zero(t, pool.ReservationSnapshot().ReservedBytes)
}
