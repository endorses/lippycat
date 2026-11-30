package voip

import (
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func replayClockTracker(t *testing.T) (*CallTracker, *observationclock.Clock) {
	t.Helper()
	clock := observationclock.NewReplay()
	cfg := DefaultConfig()
	cfg.ObservationClock = clock
	cfg.CallExpirationTime = time.Minute
	cfg.PCAPGracePeriod = 5 * time.Second
	tracker := NewCallTrackerWithConfig(cfg)
	t.Cleanup(tracker.Shutdown)
	return tracker, clock
}

func TestCallTrackerReplayExpiryInclusiveBeforeRefresh(t *testing.T) {
	for _, at := range []time.Time{time.Time{}, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), time.Unix(0, 0)} {
		t.Run(at.Format(time.RFC3339), func(t *testing.T) {
			tracker, clock := replayClockTracker(t)
			clock.Advance(at)
			original := tracker.GetOrCreateCallAt("call", layers.LinkTypeEthernet, at)
			require.NotNil(t, original)
			require.Equal(t, at, original.Created)
			require.False(t, tracker.janitorStarted)
			clock.Advance(at.Add(time.Minute - time.Nanosecond))
			require.True(t, tracker.IsCallActive("call"))
			clock.Advance(at.Add(time.Minute))
			_, err := tracker.GetCall("call")
			require.Error(t, err)
			original.SetCallInfoStateAt("INVITE", at.Add(-time.Hour))
			require.Equal(t, "NEW", original.State)
			replacement := tracker.GetOrCreateCallAt("call", layers.LinkTypeEthernet, at.Add(-time.Hour))
			require.NotNil(t, replacement)
			require.NotSame(t, original, replacement)
			require.Equal(t, at.Add(-time.Hour), replacement.Created)
			// Backward physical presentation never rewinds the retention timeline.
			clock.Advance(at)
			require.True(t, tracker.IsCallActive("call"))
			tracker.AdvanceObservation(at.Add(2 * time.Minute))
			require.False(t, tracker.IsCallActive("call"))
		})
	}
}

func TestCallTrackerReplayCompletionGraceAndPhysicalTimes(t *testing.T) {
	tracker, clock := replayClockTracker(t)
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	clock.Advance(at)
	call := tracker.GetOrCreateCallAt("call", layers.LinkTypeEthernet, at)
	tracker.PinCall("call")
	clock.Advance(at.Add(time.Second))
	physicalEnd := at.Add(-time.Second)
	call.SetCallInfoStateAt("BYE", physicalEnd)
	require.Equal(t, physicalEnd, call.LastUpdated)
	require.Equal(t, physicalEnd, *call.EndTime)
	require.Empty(t, tracker.completionTimers)
	tracker.AdvanceObservation(at.Add(6*time.Second - time.Nanosecond))
	_, err := tracker.GetCall("call")
	require.NoError(t, err)
	tracker.AdvanceObservation(at.Add(6 * time.Second))
	_, err = tracker.GetCall("call")
	require.Error(t, err, "completion grace ends inclusively even when pinned")
	replacement := tracker.GetOrCreateCallAt("call", layers.LinkTypeEthernet, at)
	require.NotNil(t, replacement)
	// A removed generation cannot update the new call or its presentation.
	call.SetCallInfoStateAt("INVITE", at)
	require.Equal(t, "NEW", replacement.State)
}

func TestCallTrackerLiveClockClampsWallJump(t *testing.T) {
	now := time.Unix(1000, 0)
	clock := observationclock.NewLive(func() time.Time { return now })
	cfg := DefaultConfig()
	cfg.ObservationClock = clock
	cfg.CallExpirationTime = time.Minute
	tracker := NewCallTrackerWithConfig(cfg)
	defer tracker.Shutdown()
	require.NotNil(t, tracker.GetOrCreateCallAt("call", layers.LinkTypeEthernet, time.Time{}))
	now = now.Add(-time.Hour)
	require.True(t, tracker.IsCallActive("call"))
	now = time.Unix(1060, 0)
	require.False(t, tracker.IsCallActive("call"))
}

func TestCallTrackerReplayMediaCannotReviveExpiredEndpoints(t *testing.T) {
	tracker, clock := replayClockTracker(t)
	at := time.Unix(0, 0)
	clock.Advance(at)
	call := tracker.GetOrCreateCallAt("media", layers.LinkTypeEthernet, at)
	tracker.registerEndpoint("192.0.2.2:20000", call.CallID)
	clock.Advance(at.Add(time.Minute - time.Nanosecond))
	require.Equal(t, call.CallID, tracker.GetCallIDForPacket(clockTestRTPPacket(t)))
	require.Equal(t, at, call.LastUpdated, "media retention touch does not overwrite physical SIP time")
	// Media touched just before expiry extends idle retention from that observed
	// instant, but a packet at the next exact deadline cannot refresh the owner.
	clock.Advance(at.Add(2*time.Minute - time.Nanosecond))
	require.Empty(t, tracker.GetCallIDForPacket(clockTestRTPPacket(t)))
	require.Empty(t, tracker.registry.CallIDsForEndpoint("192.0.2.2:20000"))
}

func clockTestRTPPacket(t *testing.T) gopacket.Packet {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	udp := &layers.UDP{SrcPort: 10000, DstPort: 20000}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	b := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload([]byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1})))
	return gopacket.NewPacket(b.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
}

func TestCallTrackerPinCannotReviveExpiredLifetime(t *testing.T) {
	tracker, clock := replayClockTracker(t)
	at := time.Unix(1000, 0)
	clock.Advance(at)
	require.NotNil(t, tracker.GetOrCreateCallAt("expired", layers.LinkTypeEthernet, at))
	clock.Advance(at.Add(time.Minute))
	tracker.PinCall("expired")
	_, err := tracker.GetCall("expired")
	require.Error(t, err)
	// Pinning an absent call remains supported, but it protects a fresh lifetime.
	require.NotNil(t, tracker.GetOrCreateCallAt("expired", layers.LinkTypeEthernet, at))
	clock.Advance(at.Add(2 * time.Minute))
	_, err = tracker.GetCall("expired")
	require.NoError(t, err)
	tracker.UnpinCall("expired")
	require.Empty(t, tracker.callMap)
}

func TestCallTrackerConstructorsDoNotMutateConfigOrShareDefaultClock(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ObservationClock = nil
	first := newCallTracker(cfg, cfg.MaxCalls, NoopCallOutput{})
	defer first.Shutdown()
	second := newCallTracker(cfg, cfg.MaxCalls, NoopCallOutput{})
	defer second.Shutdown()
	require.Nil(t, cfg.ObservationClock)
	require.NotSame(t, first.ObservationClock(), second.ObservationClock())
	// Explicit injection intentionally shares the capture owner's timeline.
	cfg.ObservationClock = observationclock.NewReplay()
	third := newCallTracker(cfg, cfg.MaxCalls, NoopCallOutput{})
	defer third.Shutdown()
	require.Same(t, cfg.ObservationClock, third.ObservationClock())
	require.False(t, third.janitorStarted)
}

// The preexisting cleanupOldCalls contract disables idle expiration for
// nonpositive durations; the independent completion grace still applies.
func TestCallTrackerNonpositiveIdleExpiryPreservesCompletionDeadline(t *testing.T) {
	for _, duration := range []time.Duration{0, -time.Second} {
		t.Run(duration.String(), func(t *testing.T) {
			clock := observationclock.NewReplay()
			at := time.Unix(1000, 0)
			clock.Advance(at)
			cfg := DefaultConfig()
			cfg.ObservationClock = clock
			cfg.CallExpirationTime = duration
			cfg.PCAPGracePeriod = time.Second
			tracker := NewCallTrackerWithConfig(cfg)
			defer tracker.Shutdown()
			call := tracker.GetOrCreateCallAt("call", layers.LinkTypeEthernet, at)
			require.NotNil(t, call)
			tracker.AdvanceObservation(at.Add(24 * time.Hour))
			current, err := tracker.GetCall("call")
			require.NoError(t, err)
			require.Same(t, call, current)
			call.SetCallInfoStateAt("BYE", at)
			tracker.AdvanceObservation(at.Add(24*time.Hour + time.Second))
			_, err = tracker.GetCall("call")
			require.Error(t, err)
		})
	}
}

func TestHunterLiveCompletionWakeChecksCaptureDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		at := time.Unix(100, 0)
		var elapsed atomic.Int64
		cfg := DefaultConfig()
		cfg.ObservationClock = observationclock.NewLive(func() time.Time { return at.Add(time.Duration(elapsed.Load())) })
		cfg.PCAPGracePeriod = 5 * time.Second
		tracker := NewCallTrackerWithConfig(cfg)
		defer tracker.Shutdown()
		call := tracker.GetOrCreateCallAt("same", layers.LinkTypeEthernet, at)
		require.NotNil(t, call)
		tracker.registerEndpoint("192.0.2.2:20000", call.CallID)
		call.SetCallInfoStateAt("BYE", at.Add(-time.Hour))
		elapsed.Store(int64(cfg.PCAPGracePeriod - time.Nanosecond))
		time.Sleep(cfg.PCAPGracePeriod)
		synctest.Wait()
		packet := clockTestRTPPacket(t)
		require.Equal(t, "same", tracker.GetCallIDForPacket(packet))
		elapsed.Store(int64(cfg.PCAPGracePeriod))
		require.Empty(t, tracker.GetCallIDForPacket(packet))
		replacement := tracker.GetOrCreateCallAt("same", layers.LinkTypeEthernet, at)
		require.NotSame(t, call, replacement)
		retired, err := tracker.finishCompletionIfDue("same", call)
		require.NoError(t, err)
		require.False(t, retired)
		active, err := tracker.GetCall("same")
		require.NoError(t, err)
		require.Same(t, replacement, active)
	})
}
