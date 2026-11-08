package detector

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures/voip"
	"github.com/endorses/lippycat/internal/pkg/testutil/radiusfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestObservationDeadlineExpiresBeforeLookupAndRefresh(t *testing.T) {
	clock := observationclock.NewReplay()
	first := time.Unix(-1000, 123)
	clock.Advance(first)
	cache := NewDetectionCacheWithClock(time.Minute, 8, clock)
	flows := NewFlowTrackerWithClock(time.Minute, 8, clock)
	state := NewStateMachineWithClock(time.Minute, clock)
	t.Cleanup(cache.Close)
	t.Cleanup(flows.Close)
	t.Cleanup(state.Close)
	result := &signatures.DetectionResult{Protocol: "old"}
	cache.Set("lookup", result)
	cache.Set("refresh", result)
	oldFlow := flows.GetOrCreate("flow")
	oldFlow.SetMetadata("old", true)
	state.Set("state", "old")
	state.Set("refresh", "old")

	clock.Advance(first.Add(time.Minute - time.Nanosecond))
	require.Same(t, result, cache.Get("lookup"))
	require.Same(t, oldFlow, flows.Get("flow"), "read-only lookup does not refresh activity")
	value, found := state.Get("state")
	require.True(t, found)
	require.Equal(t, "old", value)

	deadline := first.Add(time.Minute)
	clock.Advance(deadline)
	require.Nil(t, cache.Get("lookup"))
	cache.Set("refresh", &signatures.DetectionResult{Protocol: "new"})
	require.EqualValues(t, 2, cache.expiredRemovals.Load(), "refresh first retires the expired owner")
	newFlow := flows.GetOrCreate("flow")
	require.NotSame(t, oldFlow, newFlow)
	require.Equal(t, deadline, newFlow.FirstSeen)
	_, found = newFlow.GetMetadata("old")
	require.False(t, found)
	_, found = state.Get("state")
	require.False(t, found)
	state.Set("refresh", "new")
	require.Equal(t, deadline, state.states["refresh"].Created, "expired state must be recreated rather than refreshed")

	clock.Advance(first)
	require.Nil(t, cache.Get("lookup"))
	require.Same(t, newFlow, flows.GetOrCreate("flow"))
	require.Equal(t, deadline, newFlow.LastSeenTime())
	_, found = state.Get("state")
	require.False(t, found)
}

func TestReplayUnclassifiedRecordsExpireAllDetectorState(t *testing.T) {
	d := NewReplayWithDefaultSignatures()
	t.Cleanup(d.Shutdown)
	first := time.Unix(100, 0)
	d.AdvanceObservation(first)
	d.cache.Set("unrelated", &signatures.DetectionResult{Protocol: "old"})
	d.flows.GetOrCreate("unrelated").SetState("old")
	var sip *voip.SIPSignature
	for _, sig := range d.GetSignatures() {
		if s, ok := sig.(*voip.SIPSignature); ok {
			sip = s
		}
	}
	require.NotNil(t, sip)
	require.NotNil(t, sip.Detect(&signatures.DetectionContext{Payload: []byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: clock-test\r\nContent-Length: 0\r\n\r\n"), SrcIP: "192.0.2.1", DstIP: "192.0.2.2"}))
	require.EqualValues(t, 1, d.Telemetry().SIPIPPairEntries)

	unknown := createTestPacket([]byte("unclassified observation"))
	unknown.Metadata().Timestamp = first.Add(30 * time.Minute)
	require.Equal(t, "unknown", d.DetectWithoutCache(unknown).Protocol)
	require.Nil(t, d.cache.Get("unrelated"))
	require.Nil(t, d.flows.Get("unrelated"))
	require.Zero(t, d.Telemetry().SIPIPPairEntries)
	require.EqualValues(t, 1, d.Telemetry().SIPIPPairTTLEvictions)

	unknown.Metadata().Timestamp = first
	require.Equal(t, "unknown", d.Detect(unknown).Protocol)
	require.Equal(t, first.Add(30*time.Minute), d.ObservationClock().Now())
	require.Zero(t, d.Telemetry().SIPIPPairEntries)
	before := d.Telemetry()
	require.Equal(t, before, d.Telemetry(), "snapshots neither advance time nor expire state")
}

func TestReplayRadiusFastPathStillAdvancesObservationTime(t *testing.T) {
	d := NewReplayWithDefaultSignatures()
	t.Cleanup(d.Shutdown)
	file, err := os.Open(filepath.Join(radiusfixture.Write(t), "acceptance.pcap"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, file.Close()) })
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	raw, ci, err := reader.ReadPacketData()
	require.NoError(t, err)
	packet := gopacket.NewPacket(raw, reader.LinkType(), gopacket.Default)
	ci.Timestamp = time.Unix(500, 0)
	packet.Metadata().CaptureInfo = ci
	require.Equal(t, "RADIUS", d.Detect(packet).Protocol)
	require.Equal(t, packet.Metadata().Timestamp, d.ObservationClock().Now())
	require.Zero(t, d.flows.Size(), "RADIUS retains its fast path without a generic flow")
}

func TestReplayDetectorsHaveIndependentPassesAndNoMaintenanceWorkers(t *testing.T) {
	shared := GetDefaultIfInitialized()
	first, second := NewReplayWithDefaultSignatures(), NewReplayWithDefaultSignatures()
	t.Cleanup(first.Shutdown)
	t.Cleanup(second.Shutdown)
	first.AdvanceObservation(time.Unix(100, 0))
	second.AdvanceObservation(time.Unix(50, 0))
	first.cache.Set("flow", &signatures.DetectionResult{Protocol: "first"})
	require.Nil(t, second.cache.Get("flow"))
	require.Equal(t, shared, GetDefaultIfInitialized())
	for _, d := range []*Detector{first, second} {
		select {
		case <-d.flows.cleanupDone:
		default:
			t.Fatal("replay unexpectedly started flow maintenance")
		}
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); first.Shutdown() }()
	}
	wg.Wait()
	second.AdvanceObservation(time.Unix(51, 0))
	require.Equal(t, time.Unix(51, 0), second.ObservationClock().Now())
}

func TestLiveDetectorUsesInjectedClockAcrossRetentionOwners(t *testing.T) {
	var mu sync.Mutex
	current := time.Now()
	first := current
	clock := observationclock.NewLive(func() time.Time { mu.Lock(); defer mu.Unlock(); return current })
	d, err := NewWithConfigAndClock(DefaultLimits(), clock)
	require.NoError(t, err)
	t.Cleanup(d.Shutdown)
	d.cache.Set("flow", &signatures.DetectionResult{Protocol: "old"})
	flow := d.flows.GetOrCreate("flow")
	state := NewStateMachineWithClock(time.Minute, d.ObservationClock())
	t.Cleanup(state.Close)
	state.Set("state", "old")
	d.AdvanceObservation(first.Add(24 * time.Hour))
	require.NotNil(t, d.cache.Get("flow"), "capture timestamps cannot advance live retention")
	mu.Lock()
	current = first.Add(10 * time.Minute)
	mu.Unlock()
	require.Nil(t, d.cache.Get("flow"))
	require.NotSame(t, flow, d.flows.GetOrCreate("flow"))
	_, found := state.Get("state")
	require.False(t, found)
	mu.Lock()
	current = first
	mu.Unlock()
	require.Equal(t, first.Add(10*time.Minute), clock.Now())
}
