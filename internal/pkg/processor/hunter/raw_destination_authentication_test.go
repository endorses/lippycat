package hunter

import (
	"context"
	"errors"
	"testing"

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
		require.False(t, m.mu.TryLock(), "registration publication must remain excluded during signing")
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
