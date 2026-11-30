package hunter

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestRawAuthenticationPinsHunterPacketRegistration(t *testing.T) {
	m := NewManager("processor", 0, nil)
	_, _, err := m.Register("edge", "host", nil, nil)
	require.NoError(t, err)
	contract, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	callbackErr := errors.New("signing failed")
	require.ErrorIs(t, m.WithPacketStreamRegistration(context.Background(), "edge", contract, func() error {
		require.True(t, m.mu.TryLock(), "signing leaves the manager available")
		m.mu.Unlock()
		require.False(t, contract.hunter.streamRegistration.admission.TryLock(), "registration publication must wait for signing")
		return callbackErr
	}), callbackErr)
	_, _, err = m.Register("edge", "replacement", nil, nil)
	require.NoError(t, err)
	called := false
	require.ErrorIs(t, m.WithPacketStreamRegistration(context.Background(), "edge", contract, func() error { called = true; return nil }), ErrPacketStreamRegistration)
	require.False(t, called)
	current, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, m.WithPacketStreamRegistration(ctx, "edge", current, func() error { called = true; return nil }), context.Canceled)
	require.False(t, called)
	_, _, err = m.Register("events", "host", nil, nil, ForwardingContract{Mode: management.ForwardingMode_FORWARDING_MODE_EVENTS})
	require.NoError(t, err)
	_, ok = m.AdmitPacketStream("events")
	require.False(t, ok)
	require.ErrorIs(t, m.WithPacketStreamRegistration(context.Background(), "missing", nil, func() error { called = true; return nil }), ErrPacketStreamRegistration)
	require.False(t, called)
}

func TestPacketCustodyReceiptDuringStaleRemovalKeepsRegistration(t *testing.T) {
	m := NewManager("central", 1, nil)
	h, _, err := m.Register("edge", "source", nil, nil)
	require.NoError(t, err)
	m.UpdateHeartbeat("edge", 0, management.HunterStatus_STATUS_ERROR, nil)
	contract, ok := m.AdmitPacketStream("edge")
	require.True(t, ok)
	h.streamRegistration.admission.RLock()
	release := sync.OnceFunc(h.streamRegistration.admission.RUnlock)
	defer release()
	removed := make(chan []string, 1)
	go func() { removed <- m.RemoveStale(0) }()
	require.Eventually(t, func() bool {
		if h.streamRegistration.admission.TryRLock() {
			h.streamRegistration.admission.RUnlock()
			return false
		}
		return true
	}, time.Second, time.Millisecond)
	require.NoError(t, m.RecordPacketReceipt(t.Context(), "edge", contract, 1))
	release()
	require.Empty(t, <-removed)
	require.True(t, m.ValidatePacketStream("edge", contract))
}
