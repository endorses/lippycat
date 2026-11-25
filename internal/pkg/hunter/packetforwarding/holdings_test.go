//go:build hunter || all

package packetforwarding

import (
	"context"
	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetqueuetelemetry"
	"github.com/endorses/lippycat/internal/pkg/packetspool"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/stretchr/testify/require"
	"testing"
	"time"
)

func replayHolding(r *packetqueuetelemetry.HoldingRegistry, kind data.PacketHoldingKind) *packetqueuetelemetry.Holding {
	held, _ := r.Snapshot()
	for _, h := range held {
		if h.Kind == kind {
			return h
		}
	}
	return nil
}
func TestReliableReplayAndExpectedHoldingObserveSeparateReferences(t *testing.T) {
	f := newRawProgressFixture(t, packetspool.DropNew, time.Now, 0)
	f.enqueue(t, 1)
	pool := payloadbudget.New(1 << 20)
	f.stream.payloadPool = pool
	registry := packetqueuetelemetry.NewHoldingRegistry()
	one := uint64(1)
	f.stream.pendingHolding = registry.Register(3, nil, &one)
	f.stream.expectedHolding = registry.Register(4, nil, &one)
	wire := &creditBlockedWire{entered: make(chan *data.ReliablePacketMessage, 1), release: make(chan struct{}), control: make(chan *data.ReliablePacketControl, 1)}
	f.stream.ReliablePacketService_StreamReliablePacketsClient = wire
	_, done := runRawProgress(t, f, func(context.Context) error { return nil })
	message := <-wire.entered
	require.EqualValues(t, 1, replayHolding(registry, 3).BatchSlots)
	require.EqualValues(t, len(message.Batch.Packets), replayHolding(registry, 4).PacketProducts)
	bytes := pool.ReservationSnapshot().ReservedBytes
	require.Positive(t, bytes)
	wire.control <- &data.ReliablePacketControl{ProtocolVersion: 1, Identity: f.stream.identity, Receipt: f.receipt(t, message)}
	_, err := f.stream.Recv()
	require.NoError(t, err)
	require.Zero(t, replayHolding(registry, 4).BatchSlots)
	require.EqualValues(t, 1, replayHolding(registry, 3).BatchSlots)
	require.Equal(t, bytes, pool.ReservationSnapshot().ReservedBytes, "overlapping stage refs do not double prepaid bytes")
	close(wire.release)
	require.Error(t, awaitRawProgress(t, done).err)
	require.Zero(t, replayHolding(registry, 3).BatchSlots)
	f.stream.RetireAfterJoin()
	held, _ := registry.Snapshot()
	require.Empty(t, held)
	require.Zero(t, pool.ReservationSnapshot().ReservedBytes)
}
