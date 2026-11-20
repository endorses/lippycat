package hunter

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestPacketReceiptUsesCurrentRegistrationAndReceiverClock(t *testing.T) {
	m := NewManager("central", 0, nil)
	now := time.Unix(1000, 0)
	m.now = func() time.Time { return now }
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	contract, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	now = now.Add(time.Second)
	require.NoError(t, m.RecordPacketReceipt(context.Background(), "edge", contract, 3))
	got := m.GetAll("edge")[0]
	require.Equal(t, now.UnixNano(), got.LastHeartbeat)
	require.EqualValues(t, 3, got.PacketsReceived)
	require.Equal(t, management.HunterStatus_STATUS_WARNING, got.Status)
	require.False(t, got.StatsReported)

	// A validated duplicate or loss-only network message proves contact without
	// claiming any new packet products or source health/statistics report.
	now = now.Add(time.Second)
	require.NoError(t, m.RecordPacketReceipt(context.Background(), "edge", contract, 0))
	got = m.GetAll("edge")[0]
	require.Equal(t, now.UnixNano(), got.LastHeartbeat)
	require.EqualValues(t, 3, got.PacketsReceived)
	require.Zero(t, m.MarkStale(time.Second))
	now = now.Add(time.Second + time.Nanosecond)
	require.Equal(t, 1, m.MarkStale(time.Second))

	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	before := m.GetAll("edge")[0]
	now = now.Add(time.Second)
	require.ErrorIs(t, m.RecordPacketReceipt(context.Background(), "edge", contract, 9), ErrPacketStreamRegistration)
	require.Equal(t, before, m.GetAll("edge")[0])
	current, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	for _, rejected := range []struct {
		id       string
		contract *PacketStreamContract
	}{
		{"unknown", current}, {"edge", nil}, {"unknown", nil},
	} {
		require.ErrorIs(t, m.RecordPacketReceipt(context.Background(), rejected.id, rejected.contract, 9), ErrPacketStreamRegistration)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, m.RecordPacketReceipt(ctx, "edge", current, 9), context.Canceled)
	require.Equal(t, before, m.GetAll("edge")[0])

	_, _, err = m.Register("edge", "events", nil, nil, ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_EVENTS})
	require.NoError(t, err)
	eventOwner, _ := m.Get("edge")
	before = m.GetAll("edge")[0]
	require.ErrorIs(t, m.RecordPacketReceipt(context.Background(), "edge", &PacketStreamContract{hunter: eventOwner}, 9), ErrPacketStreamRegistration)
	require.Equal(t, before, m.GetAll("edge")[0])
}

func TestPacketReceiptRechecksCancellationAfterManagerLock(t *testing.T) {
	m := NewManager("central", 0, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	contract, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	before := m.GetAll("edge")[0]
	// The first context check blocks until cancellation has happened while the
	// receipt is entering its critical section. No sleeps or scheduler guesses.
	ctx, cancel := context.WithCancel(context.Background())
	ctxWithGate := &packetReceiptContext{Context: ctx, checked: make(chan struct{}), release: make(chan struct{})}
	m.mu.Lock()
	done := make(chan error, 1)
	go func() { done <- m.RecordPacketReceipt(ctxWithGate, "edge", contract, 1) }()
	<-ctxWithGate.checked
	cancel()
	close(ctxWithGate.release)
	m.mu.Unlock()
	require.ErrorIs(t, <-done, context.Canceled)
	require.Equal(t, before, m.GetAll("edge")[0])
}

type packetReceiptContext struct {
	context.Context
	checked chan struct{}
	release chan struct{}
	first   bool
}

func (c *packetReceiptContext) Err() error {
	if !c.first {
		c.first = true
		close(c.checked)
		<-c.release
		return nil
	}
	return c.Context.Err()
}
