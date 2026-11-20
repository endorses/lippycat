package downstream

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/stretchr/testify/require"
)

func TestRelayPacketReceiptRefreshesOnlyExactImmediateRegistration(t *testing.T) {
	m := NewManager(true, "", "", "", false, "")
	t.Cleanup(m.cancel)
	old := time.Unix(100, 0)
	registered := &ProcessorInfo{ProcessorID: "relay", LastSeen: old, PacketGeneration: 1, ForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS}
	m.downstreams["relay"] = registered
	contract, ok := m.AdmitPacketStream("relay")
	require.True(t, ok)
	for range 3 {
		before := time.Now()
		require.NoError(t, m.RecordPacketReceipt(t.Context(), "relay", contract))
		require.False(t, registered.LastSeen.Before(before), "actual contact uses receiver time, without a supplied packet timestamp")
		require.False(t, registered.TopologyStreamActive, "packet contact does not replace topology-stream health")
	}
	current := registered.LastSeen
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, m.RecordPacketReceipt(ctx, "relay", contract), context.Canceled)
	require.Equal(t, current, registered.LastSeen)
	require.ErrorIs(t, m.RecordPacketReceipt(t.Context(), "origin", contract), ErrPacketStreamRegistration)
	require.Equal(t, current, registered.LastSeen)
	registered.mu.Lock()
	registered.PacketGeneration++
	registered.RawLinkTypeBits = 32
	registered.mu.Unlock()
	// Relay admission captures the receipt token before reading the profile.
	// Re-registration between those operations may expose a newer profile,
	// but its post-snapshot registration check must refuse the old token.
	negotiated := m.Get("relay").GetForwardingContract()
	require.EqualValues(t, 32, negotiated.RawLinkTypeBits)
	admitted := false
	require.ErrorIs(t, m.WithPacketStreamRegistration(t.Context(), "relay", contract, func() error { admitted = true; return nil }), ErrPacketStreamRegistration)
	require.False(t, admitted)
	require.ErrorIs(t, m.RecordPacketReceipt(t.Context(), "relay", contract), ErrPacketStreamRegistration)
	require.Equal(t, current, registered.LastSeen, "reused registration records still require exact generation")
	contract, ok = m.AdmitPacketStream("relay")
	require.True(t, ok)
	replacement := &ProcessorInfo{ProcessorID: "relay", LastSeen: old, PacketGeneration: registered.PacketGeneration, ForwardingMode: management.ForwardingMode_FORWARDING_MODE_PACKETS}
	m.downstreams["relay"] = replacement
	require.ErrorIs(t, m.RecordPacketReceipt(t.Context(), "relay", contract), ErrPacketStreamRegistration)
	require.Equal(t, old, replacement.LastSeen, "same ID and generation cannot redirect an old record token")
	contract, ok = m.AdmitPacketStream("relay")
	require.True(t, ok)
	replacement.ForwardingMode = management.ForwardingMode_FORWARDING_MODE_EVENTS
	require.ErrorIs(t, m.RecordPacketReceipt(t.Context(), "relay", contract), ErrPacketStreamRegistration)
	require.Equal(t, old, replacement.LastSeen)
}
