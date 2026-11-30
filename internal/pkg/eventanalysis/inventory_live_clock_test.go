package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

func TestInventoryDedupUsesItsSourceClockAcrossInputs(t *testing.T) {
	r, d, sink := inventoryRuntime(t)
	t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
	const retention = 10 * time.Second
	r.cfg.Policy.Inventory.Retention = retention
	require.NoError(t, r.Reset())
	r.cfg.NativeLiveTCPRetention, r.cfg.LiveExpiry = true, true
	now := time.Time{}
	r.cfg.LiveExpiryNow = func() time.Time { return now }
	source := Source{NodeID: "edge", CaptureSource: "same"}
	at := time.Unix(1800000000, 0)
	paths := []string{"native", "captured_batch", "replay"}
	for _, path := range paths {
		observeClockFlow(t, r, path, source, dnsInventoryPacket(t, at, false, 1, "clock.test"))
	}
	// A later hardware stamp from another tuple has no bearing on the elapsed
	// interval needed by any native request, or on transported/replay proof.
	observeClockFlow(t, r, "native", source, observationExpiryPacket(t, 45001, at.Add(24*time.Hour)))
	for _, path := range paths {
		observeClockFlow(t, r, path, source, dnsInventoryPacket(t, at.Add(time.Millisecond), true, 1, "clock.test"))
	}
	require.NoError(t, d.Flush(context.Background()))
	first := inventoryEvents(sink)
	require.Len(t, first, 9)
	for _, e := range first {
		require.True(t, e.Envelope().Timestamp.Equal(at))
	}
	require.Equal(t, 9, r.Stats().Inventory.Entries)
	now = now.Add(retention - time.Nanosecond)
	r.expireIdle(now)
	for _, path := range paths {
		observeClockFlow(t, r, path, source, dnsInventoryPacket(t, at.Add(2*time.Millisecond), true, 1, "clock.test"))
	}
	require.Equal(t, 9, r.Stats().Inventory.Entries)
	require.NoError(t, d.Flush(context.Background()))
	require.Len(t, inventoryEvents(sink), 9)
	now = now.Add(time.Nanosecond)
	r.expireIdle(now)
	require.Equal(t, 6, r.Stats().Inventory.Entries, "only native dedup reached its boundary")
	observeClockFlow(t, r, "native", source, dnsInventoryPacket(t, at.Add(-time.Second), true, 1, "clock.test"))
	require.NoError(t, d.Flush(context.Background()))
	require.Len(t, inventoryEvents(sink), 9, "an older same-flow record cannot republish historical proof")
	observeClockFlow(t, r, "native", source, dnsInventoryPacket(t, at.Add(3*time.Millisecond), true, 1, "clock.test"))
	require.NoError(t, d.Flush(context.Background()))
	require.Len(t, inventoryEvents(sink), 12)
	r.EOFDomain(clockdomain.Live)
	require.Equal(t, 3, r.Stats().Inventory.Entries)
	r.EOFDomain(clockdomain.Replay)
	require.Zero(t, r.Stats().Inventory.Bytes)
}

func TestNativeTCPInventoryCompletionIgnoresUnrelatedHardwareJump(t *testing.T) {
	r, d, sink := inventoryRuntime(t)
	t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
	r.cfg.NativeLiveTCPRetention = true
	r.cfg.LiveExpiryNow = func() time.Time { return time.Time{} }
	at := time.Unix(1800000000, 0)
	source := Source{NodeID: "edge", CaptureSource: "same"}
	send := func(reverse bool, seq, ack uint32, flags, payload string, offset time.Duration) {
		observeClockFlow(t, r, "native", source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, seq, ack, flags, payload, at.Add(offset)))
	}
	send(false, 100, 0, "S", "", 0)
	send(true, 500, 101, "SA", "", time.Millisecond)
	send(false, 101, 501, "A", "", 2*time.Millisecond)
	observeClockFlow(t, r, "native", source, observationExpiryPacket(t, 45001, at.Add(24*time.Hour)))
	send(false, 101, 501, "PA", "GET / HTTP/1.1\r\nHost: clock.test\r\n\r\n", 3*time.Millisecond)
	assertInventoryBeforeConnectionExpiry(t, d, sink, 2, 1)
	last := inventoryEvents(sink)[2].(events.KnownServiceEvent)
	require.Equal(t, "http", last.Protocol)
	require.True(t, at.Equal(last.Envelope().Timestamp))
}
