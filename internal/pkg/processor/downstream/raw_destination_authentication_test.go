package downstream

import (
	"context"
	"errors"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestRawAuthenticationPinsRelayPacketRegistration(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(m.cancel)
	registered := &ProcessorInfo{ProcessorID: "relay", PacketGeneration: 1, ForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS}
	m.downstreams["relay"] = registered
	contract, ok := m.AdmitPacketStream("relay")
	require.True(t, ok)
	callbackErr := errors.New("signing failed")
	require.ErrorIs(t, m.WithPacketStreamRegistration(context.Background(), "relay", contract, func() error {
		require.False(t, m.mu.TryLock(), "relay removal must remain excluded during signing")
		require.False(t, registered.mu.TryLock(), "relay profile replacement must remain excluded during signing")
		return callbackErr
	}), callbackErr)
	registered.mu.Lock()
	registered.PacketGeneration++
	registered.mu.Unlock()
	called := false
	require.ErrorIs(t, m.WithPacketStreamRegistration(context.Background(), "relay", contract, func() error { called = true; return nil }), ErrPacketStreamRegistration)
	require.False(t, called, "reused record cannot hide re-registration")
	contract, ok = m.AdmitPacketStream("relay")
	require.True(t, ok)
	m.downstreams["relay"] = &ProcessorInfo{ProcessorID: "relay", PacketGeneration: registered.PacketGeneration, ForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS}
	require.ErrorIs(t, m.WithPacketStreamRegistration(context.Background(), "relay", contract, func() error { called = true; return nil }), ErrPacketStreamRegistration)
	contract, ok = m.AdmitPacketStream("relay")
	require.True(t, ok)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, m.WithPacketStreamRegistration(ctx, "relay", contract, func() error { called = true; return nil }), context.Canceled)
	require.False(t, called)
	m.downstreams["relay"].ForwardingMode = management.ForwardingMode_FORWARDING_MODE_EVENTS
	_, ok = m.AdmitPacketStream("relay")
	require.False(t, ok)
	require.ErrorIs(t, m.WithPacketStreamRegistration(context.Background(), "relay", contract, func() error { called = true; return nil }), ErrPacketStreamRegistration)
	require.False(t, called)
}

func TestPacketCustodyPinsRelayWithoutHoldingPeerMap(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(m.cancel)
	relay := &ProcessorInfo{ProcessorID: "relay", PacketGeneration: 1, ForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS}
	m.downstreams["relay"] = relay
	contract, ok := m.AdmitPacketStream("relay")
	require.True(t, ok)
	writeErr := errors.New("durable admission failed")
	require.ErrorIs(t, m.WithPacketCustodyRegistration(t.Context(), "relay", contract, func() error {
		require.True(t, m.mu.TryLock(), "other peers are accessible during the disk transaction")
		m.mu.Unlock()
		require.False(t, relay.mu.TryLock(), "replacement waits for an admitted write")
		return writeErr
	}), writeErr)
	m.downstreams["relay"] = &ProcessorInfo{ProcessorID: "relay", PacketGeneration: 1, ForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS}
	fail := func() error { t.Fatal("stale owner entered storage"); return nil }
	require.ErrorIs(t, m.WithPacketCustodyRegistration(t.Context(), "relay", contract, fail), ErrPacketStreamRegistration)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, m.WithPacketCustodyRegistration(ctx, "relay", contract, fail), context.Canceled)
}
