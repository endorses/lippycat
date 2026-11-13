package detector

import (
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures"
	"github.com/stretchr/testify/require"
)

func TestDetectObservedKeepsSuppliedClockAcrossPacketTime(t *testing.T) {
	for _, first := range []time.Time{time.Time{}, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(first.String(), func(t *testing.T) {
			d := NewReplayWithDefaultSignatures()
			t.Cleanup(d.Shutdown)
			sip := createTestPacket([]byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: observed\r\nContent-Length: 0\r\n\r\n"))
			sip.Metadata().Timestamp = first.Add(1000 * time.Hour)
			require.Equal(t, "SIP", d.DetectObserved(first, true, sip).Protocol)
			d.cache.Set("seed", &signatures.DetectionResult{Protocol: "seed"})
			d.flows.GetOrCreate("seed")
			require.Equal(t, first, d.clock.Now())
			require.EqualValues(t, 1, d.Telemetry().SIPIPPairEntries)
			d.DetectObserved(first.Add(2000*time.Hour), false, sip)
			require.Equal(t, first, d.clock.Now())
			require.NotNil(t, d.cache.Get("seed"))
			require.NotNil(t, d.flows.Get("seed"))
			unknown := createTestPacket([]byte("unrecognized"))
			unknown.Metadata().Timestamp = first.Add(-time.Hour)
			d.DetectObserved(first.Add(30*time.Minute), true, unknown)
			require.Nil(t, d.cache.Get("seed"))
			require.Nil(t, d.flows.Get("seed"))
			require.Zero(t, d.Telemetry().SIPIPPairEntries)
			d.DetectObserved(first, true, unknown)
			require.Equal(t, first.Add(30*time.Minute), d.clock.Now())
		})
	}
}

func TestScopedObservedUnknownInitialProgressDoesNotAnchorAtGoZero(t *testing.T) {
	s, err := NewScopedSet(DefaultLimits(), nil)
	require.NoError(t, err)
	t.Cleanup(s.Shutdown)
	sip := createTestPacket([]byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: unclocked\r\nContent-Length: 0\r\n\r\n"))
	sip.Metadata().Timestamp = time.Unix(1<<40, 0)
	result, err := s.DetectObserved("scope", "pass", true, time.Unix(1<<40, 0), false, sip)
	require.NoError(t, err)
	require.Equal(t, "SIP", result.Protocol)
	// First genuine progress precedes Go zero. Whatever state an unavailable
	// observation retains must not acquire a year-one retention deadline.
	first := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	unknown := createTestPacket([]byte("unrecognized"))
	_, err = s.DetectObserved("scope", "pass", true, first, true, unknown)
	require.NoError(t, err)
	_, err = s.DetectObserved("scope", "pass", true, first.Add(30*time.Minute), true, unknown)
	require.NoError(t, err)
	require.Zero(t, s.Telemetry().SIPIPPairEntries)
}

func TestDetectDefaultStillUsesPacketAndLiveInjectedTime(t *testing.T) {
	replay := NewReplayWithDefaultSignatures()
	t.Cleanup(replay.Shutdown)
	first := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	packet := createTestPacket([]byte("unrecognized"))
	packet.Metadata().Timestamp = first
	replay.Detect(packet)
	require.Equal(t, first, replay.clock.Now())
	now := time.Time{}
	live, err := NewWithConfigAndClock(DefaultLimits(), observationclock.NewLive(func() time.Time { return now }))
	require.NoError(t, err)
	t.Cleanup(live.Shutdown)
	live.Detect(packet)
	require.Equal(t, now, live.clock.Now())
	now = now.Add(time.Minute)
	live.DetectObserved(first, false, packet)
	require.Equal(t, now, live.clock.Now())
}

func TestScopedFirstKnownClearsOnlyUnclockedTimelineNamespaces(t *testing.T) {
	s, err := NewScopedSet(DefaultLimits(), nil)
	require.NoError(t, err)
	t.Cleanup(s.Shutdown)
	packet := createTestPacket([]byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: namespace\r\nContent-Length: 0\r\n\r\n"))
	first := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, namespace := range []string{"a", "b"} {
		_, err = s.DetectObserved(namespace, "unclocked", true, time.Unix(1<<40, 0), false, packet)
		require.NoError(t, err)
	}
	_, err = s.DetectObserved("known", "sibling", true, first, true, packet)
	require.NoError(t, err)
	require.EqualValues(t, 3, s.Telemetry().SIPIPPairEntries)
	timeline := s.timelines[timelineKey{"unclocked", true}]
	require.False(t, timeline.clock.Known())
	unknown := createTestPacket([]byte("unrecognized"))
	_, err = s.DetectObserved("new", "unclocked", true, first, true, unknown)
	require.NoError(t, err)
	require.True(t, timeline.clock.Known())
	require.Equal(t, first, timeline.clock.Now())
	require.EqualValues(t, 1, s.Telemetry().SIPIPPairEntries, "known sibling retained; both unclocked namespaces cleared")
	_, err = s.DetectObserved("known", "sibling", true, first.Add(1000*time.Hour), false, packet)
	require.NoError(t, err)
	require.EqualValues(t, 1, s.Telemetry().SIPIPPairEntries)
	require.Equal(t, first, s.timelines[timelineKey{"sibling", true}].clock.Now())
}

func TestStandaloneFirstKnownDropsUnclockedRetentionWithoutResettingSharedClock(t *testing.T) {
	d := NewReplayWithDefaultSignatures()
	t.Cleanup(d.Shutdown)
	packet := createTestPacket([]byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: standalone\r\nContent-Length: 0\r\n\r\n"))
	d.DetectObserved(time.Unix(1<<40, 0), false, packet)
	require.False(t, d.clock.Known())
	require.EqualValues(t, 1, d.Telemetry().SIPIPPairEntries)
	first := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	// An external owner may have already advanced the shared clock. Clearing
	// this detector's unclocked state must not reset that owner's known progress.
	d.clock.Advance(first)
	unknown := createTestPacket([]byte("unrecognized"))
	d.DetectObserved(first.Add(-time.Hour), false, unknown)
	require.Equal(t, first, d.clock.Now())
	require.True(t, d.clock.Known())
	require.Zero(t, d.Telemetry().SIPIPPairEntries)
}

func TestLiveDetectionDoesNotSerializeBehindAnotherSignature(t *testing.T) {
	d, err := NewWithConfig(DefaultLimits())
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	entered, release, firstDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	secondDone := make(chan struct{})
	d.RegisterSignature(&MockSignature{name: "blocking-live", layer: signatures.LayerApplication, detectFn: func(ctx *signatures.DetectionContext) *signatures.DetectionResult {
		if string(ctx.Payload) == "held" {
			close(entered)
			<-release
		}
		return nil
	}})
	go func() { defer close(firstDone); d.Detect(createTestPacket([]byte("held"))) }()
	defer func() { close(release); <-firstDone; <-secondDone }()
	<-entered
	go func() {
		defer close(secondDone)
		packet := createTestPacket([]byte("independent"))
		d.BuildContext(packet)
		d.DetectObserved(time.Time{}, false, packet)
		d.DetectWithoutCache(packet)
		d.AdvanceObservation(time.Time{})
	}()
	select {
	case <-secondDone:
	case <-time.After(5 * time.Second):
		t.Fatal("independent live detection blocked behind a signature callback")
	}
}
