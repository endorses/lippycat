package hunter

import (
	"context"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPacketReceiptCounterSaturatesWithinExactRegistration(t *testing.T) {
	m := NewManager("receiver", 0, nil)
	now := time.Unix(1000, 0)
	m.now = func() time.Time { return now }
	publisher := &availabilityTopologyPublisher{}
	m.SetTopologyPublisher(publisher)
	owner, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	contract, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	snapshot := func() *ConnectedHunter { return m.GetAll("edge")[0] }
	initial := snapshot().PacketReceiptCounters
	require.NotNil(t, initial)
	require.EqualValues(t, 1, initial.Version)
	require.NotEmpty(t, initial.CounterEpoch)
	require.Zero(t, initial.AcceptedPacketProducts)
	require.False(t, initial.CountersSaturated)
	require.Nil(t, owner.PacketReceiptCounters, "identity records do not retain a mutable public snapshot")
	joined := publisher.updates[0].GetHunterConnected().Hunter
	require.True(t, proto.Equal(initial, joined.PacketReceiptCounters))
	joined.PacketReceiptCounters.CounterEpoch = "mutated"
	require.Equal(t, initial.CounterEpoch, snapshot().PacketReceiptCounters.CounterEpoch)

	m.mu.Lock()
	owner.PacketsReceived = math.MaxUint64 - 1
	m.mu.Unlock()
	now = now.Add(time.Second)
	require.NoError(t, m.RecordPacketReceipt(context.Background(), "edge", contract, 1))
	exact := snapshot()
	require.Equal(t, uint64(math.MaxUint64), exact.PacketsReceived)
	require.Equal(t, exact.PacketsReceived, exact.PacketReceiptCounters.AcceptedPacketProducts)
	require.False(t, exact.PacketReceiptCounters.CountersSaturated, "an exactly representable maximum is not a lower bound")
	now = now.Add(time.Second)
	require.NoError(t, m.RecordPacketReceipt(context.Background(), "edge", contract, 0))
	require.Equal(t, now.UnixNano(), snapshot().LastHeartbeat, "accepted duplicate or control still proves current network contact")
	require.False(t, snapshot().PacketReceiptCounters.CountersSaturated)
	require.NoError(t, m.RecordPacketReceipt(context.Background(), "edge", contract, 1))
	overflow := snapshot()
	require.Equal(t, uint64(math.MaxUint64), overflow.PacketsReceived)
	require.Equal(t, overflow.PacketsReceived, overflow.PacketReceiptCounters.AcceptedPacketProducts)
	require.True(t, overflow.PacketReceiptCounters.CountersSaturated)
	require.Equal(t, initial.CounterEpoch, overflow.PacketReceiptCounters.CounterEpoch)
	require.NoError(t, m.RecordPacketReceipt(context.Background(), "edge", contract, 0))
	require.True(t, snapshot().PacketReceiptCounters.CountersSaturated)

	// Source observations have a different owner and saturation lifetime.
	m.UpdateHeartbeat("edge", 1, management.HunterStatus_STATUS_HEALTHY, &management.HunterStats{CounterEpoch: "source-collector", CountersSaturated: proto.Bool(false), PacketsCaptured: 17})
	got := snapshot()
	require.Equal(t, "source-collector", got.CounterEpoch)
	require.Equal(t, proto.Bool(false), got.CountersSaturated)
	require.EqualValues(t, 17, got.PacketsCaptured)
	require.True(t, proto.Equal(overflow.PacketReceiptCounters, got.PacketReceiptCounters))
	got.PacketReceiptCounters.AcceptedPacketProducts = 0
	got.PacketReceiptCounters.CountersSaturated = false
	require.True(t, snapshot().PacketReceiptCounters.CountersSaturated)
	require.Equal(t, uint64(math.MaxUint64), snapshot().PacketReceiptCounters.AcceptedPacketProducts)

	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	replacement := snapshot()
	require.NotEqual(t, initial.CounterEpoch, replacement.PacketReceiptCounters.CounterEpoch)
	require.Zero(t, replacement.PacketsReceived)
	require.Zero(t, replacement.PacketReceiptCounters.AcceptedPacketProducts)
	require.False(t, replacement.PacketReceiptCounters.CountersSaturated)
	now = now.Add(time.Second)
	require.ErrorIs(t, m.RecordPacketReceipt(context.Background(), "edge", contract, 9), ErrPacketStreamRegistration)
	require.Equal(t, replacement, snapshot(), "stale registration cannot change count, metadata or contact")
	current, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, m.RecordPacketReceipt(ctx, "edge", current, 9), context.Canceled)
	require.Equal(t, replacement, snapshot())

	_, _, err = m.Register("edge", "event-owner", nil, nil, ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_EVENTS})
	require.NoError(t, err)
	require.Nil(t, snapshot().PacketReceiptCounters)
	require.Nil(t, publisher.updates[len(publisher.updates)-1].GetHunterConnected().Hunter.PacketReceiptCounters)
}

func TestPacketReceiptCounterConcurrentOverflowAndDetachedSnapshots(t *testing.T) {
	m := NewManager("receiver", 0, nil)
	owner, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	contract, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	m.mu.Lock()
	owner.PacketsReceived = math.MaxUint64 - 3
	m.mu.Unlock()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			require.NoError(t, m.RecordPacketReceipt(context.Background(), "edge", contract, 1))
		}()
	}
	for range 50 {
		s := m.GetAll("edge")[0]
		require.Equal(t, s.PacketsReceived, s.PacketReceiptCounters.AcceptedPacketProducts)
		if s.PacketReceiptCounters.CountersSaturated {
			require.Equal(t, uint64(math.MaxUint64), s.PacketsReceived)
		}
	}
	wg.Wait()
	s := m.GetAll("edge")[0]
	require.Equal(t, uint64(math.MaxUint64), s.PacketReceiptCounters.AcceptedPacketProducts)
	require.True(t, s.PacketReceiptCounters.CountersSaturated)
}
