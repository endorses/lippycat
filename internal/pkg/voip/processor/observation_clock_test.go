package processor

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/stretchr/testify/require"
)

func observedReplaySIP(t *testing.T, p *Processor, id string, physical time.Time) {
	t.Helper()
	packet := createUDPPacket(t, []byte(fmt.Sprintf("INVITE sip:b@example.test SIP/2.0\r\nFrom: <sip:a@example.test>;tag=a\r\nTo: <sip:b@example.test>\r\nCall-ID: %s\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n", id)), 5060, 5060)
	packet.Metadata().Timestamp = physical
	original := append([]byte(nil), packet.Data()...)
	result := p.ProcessPacketInfo(capture.PacketInfo{Packet: packet, SourcePath: "calls.pcap"})
	require.NotNil(t, result)
	defer result.Release()
	require.Equal(t, id, result.CallID)
	require.Equal(t, original, packet.Data())
	require.True(t, physical.Equal(packet.Metadata().Timestamp))
}
func TestProcessorReplayClockSeparatesPhysicalTimeAndInclusiveRetention(t *testing.T) {
	for _, at := range []time.Time{{}, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(at.String(), func(t *testing.T) {
			clock := observationclock.NewReplay()
			p := New(Config{ObservationClock: clock, CallTimeout: time.Minute})
			t.Cleanup(p.Close)
			p.AdvanceObservation(at)
			observedReplaySIP(t, p, "captured", at)
			call, ok := p.Call("captured")
			require.True(t, ok)
			require.True(t, at.Equal(call.Created))
			require.True(t, at.Equal(call.LastUpdated))
			p.AdvanceObservation(at.Add(10 * time.Second))
			physical := at.Add(-time.Hour)
			observedReplaySIP(t, p, "captured", physical)
			call, ok = p.Call("captured")
			require.True(t, ok)
			require.True(t, at.Equal(call.Created))
			require.True(t, physical.Equal(call.LastUpdated))
			// Maintenance samples the replay owner without consulting current wall time.
			p.cleanupExpiredCalls()
			require.Equal(t, 1, p.ActiveCallCount())
			p.AdvanceObservation(at.Add(-time.Hour))
			require.True(t, clock.Now().Equal(at.Add(10*time.Second)))
			p.AdvanceObservation(at.Add(70*time.Second - time.Nanosecond))
			require.Equal(t, 1, p.ActiveCallCount())
			p.AdvanceObservation(at.Add(70 * time.Second))
			require.Zero(t, p.ActiveCallCount())
			require.Zero(t, p.EndpointAssociationCount())
		})
	}
}
func TestProcessorReplayRTPRefreshUsesRetentionClockAndKeepsPhysicalTime(t *testing.T) {
	at := time.Time{}
	clock := observationclock.NewReplay()
	p := New(Config{ObservationClock: clock, CallTimeout: time.Minute})
	t.Cleanup(p.Close)
	p.AdvanceObservation(at)
	observedReplaySIP(t, p, "media", at)
	p.AssociateEndpoint("media", "192.0.2.2:10000")
	p.AdvanceObservation(at.Add(30 * time.Second))
	packet := createRTPPacket(t, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), 20000, 10000)
	packet.Metadata().Timestamp = at.Add(-time.Hour)
	result := p.ProcessPacketInfo(capture.PacketInfo{Packet: packet, SourcePath: "calls.pcap"})
	require.NotNil(t, result)
	defer result.Release()
	require.Equal(t, callregistry.MediaResolved, result.MediaResolution.Status)
	call, ok := p.Call("media")
	require.True(t, ok)
	require.True(t, packet.Metadata().Timestamp.Equal(call.LastUpdated))
	p.AdvanceObservation(at.Add(60 * time.Second))
	require.Equal(t, 1, p.ActiveCallCount())
	p.AdvanceObservation(at.Add(90 * time.Second))
	require.Zero(t, p.ActiveCallCount())
}
func replayScopedProcessorFixture(t *testing.T, at time.Time) (*SourceAdapter, *Processor, *Processor) {
	t.Helper()
	clock := observationclock.NewReplay()
	cfg := Config{ObservationClock: clock, CallTimeout: time.Minute}
	left, right := New(cfg), New(cfg)
	domains := mediaadmission.DefaultConfig()
	domains.InterfaceDomains = map[string]mediaadmission.DomainID{"left": 0, "right": 1}
	adapter, err := NewScopedSourceAdapter(domains, map[mediaadmission.DomainID]*SourceAdapter{0: NewSourceAdapter(left), 1: NewSourceAdapter(right)}, 5*time.Second)
	require.NoError(t, err)
	t.Cleanup(adapter.Close)
	adapter.AdvanceObservation(at)
	for _, p := range []*Processor{left, right} {
		// Explicit physical zero is retained as evidence through the native result seam.
		_, err := p.ProcessReassembledSIPResult(pipeline.SIPResult{CallID: "same", Method: "INVITE", Timestamp: at, Packet: &pipeline.PacketEnvelope{Source: pipeline.SourceProvenance{Kind: pipeline.SourcePCAPReplay}}})
		require.NoError(t, err)
		p.AssociateEndpoint("same", "192.0.2.2:10000")
	}
	return adapter, left, right
}
func TestScopedReplayCompletionUsesCaptureDrivenGraceAcrossChildren(t *testing.T) {
	for _, at := range []time.Time{{}, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)} {
		t.Run(at.String(), func(t *testing.T) {
			adapter, left, right := replayScopedProcessorFixture(t, at)
			adapter.AdvanceObservation(at.Add(30 * time.Second))
			call, _ := left.Call("same")
			left.CompleteCallLifetime("same", call.Lifetime)
			completion := callCompletionForTest(left, "same")
			require.NotNil(t, completion)
			require.Nil(t, completion.wakeup, "replay must not schedule a wall timer")
			require.True(t, completion.deadline.Equal(at.Add(35*time.Second)))
			adapter.AdvanceObservation(at.Add(35*time.Second - time.Nanosecond))
			require.Equal(t, 1, left.ActiveCallCount())
			require.Equal(t, 1, right.ActiveCallCount())
			adapter.AdvanceObservation(at.Add(35 * time.Second))
			require.Zero(t, left.ActiveCallCount())
			require.Equal(t, 1, right.ActiveCallCount())
			adapter.AdvanceObservation(at.Add(time.Minute))
			require.Equal(t, 1, right.ActiveCallCount(), "idle timeout retains exact trailing-media grace")
			adapter.AdvanceObservation(at.Add(time.Minute + 5*time.Second))
			require.Zero(t, right.ActiveCallCount())
			require.Zero(t, right.EndpointAssociationCount())
		})
	}
}
func TestScopedReplayLargeProgressDoesNotRestartExpiredGrace(t *testing.T) {
	at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	adapter, left, right := replayScopedProcessorFixture(t, at)
	adapter.AdvanceObservation(at.Add(time.Hour))
	require.Zero(t, left.ActiveCallCount())
	require.Zero(t, right.ActiveCallCount())
	require.Nil(t, callCompletionForTest(left, "same"))
	require.Nil(t, callCompletionForTest(right, "same"))
}

type processorClockTestTime struct {
	mu sync.Mutex
	at time.Time
}

func (c *processorClockTestTime) Now() time.Time   { c.mu.Lock(); defer c.mu.Unlock(); return c.at }
func (c *processorClockTestTime) Set(at time.Time) { c.mu.Lock(); defer c.mu.Unlock(); c.at = at }

func TestProcessorLiveIngressExpiresBeforeRTPRefreshAndSIPReuse(t *testing.T) {
	at := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	current := &processorClockTestTime{at: at}
	clock := observationclock.NewLive(current.Now)
	p := New(Config{ObservationClock: clock, CallTimeout: time.Minute})
	t.Cleanup(p.Close)
	observedReplaySIP(t, p, "old", at.Add(-time.Hour))
	old, ok := p.Call("old")
	require.True(t, ok)
	p.AssociateEndpoint("old", "192.0.2.2:10000")
	current.Set(at.Add(time.Minute))
	// No timer or explicit AdvanceObservation runs between these records.
	packet := createRTPPacket(t, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), 20000, 10000)
	packet.Metadata().Timestamp = at
	result := p.Process(packet)
	require.NotNil(t, result)
	defer result.Release()
	require.Equal(t, callregistry.MediaUnresolved, result.MediaResolution.Status)
	require.Empty(t, result.CallID)
	require.Zero(t, p.ActiveCallCount())
	observedReplaySIP(t, p, "old", at.Add(-time.Hour))
	currentCall, ok := p.Call("old")
	require.True(t, ok)
	require.NotEqual(t, old.Lifetime, currentCall.Lifetime, "expired SIP lifetime cannot be refreshed")
	require.True(t, currentCall.Created.Equal(at.Add(-time.Hour)), "physical evidence remains independent of live expiry")
}
func TestProcessorLiveSemanticLookupsExpireAtDeadline(t *testing.T) {
	at := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	current := &processorClockTestTime{at: at}
	p := New(Config{ObservationClock: observationclock.NewLive(current.Now), CallTimeout: time.Minute})
	t.Cleanup(p.Close)
	p.AssociateEndpoint("media", "192.0.2.2:10000")
	current.Set(at.Add(time.Minute))
	require.Equal(t, callregistry.MediaUnresolved, p.ResolveMediaEndpoints("", "192.0.2.2:10000").Status)
	require.Zero(t, p.ActiveCallCount())
	p.AssociateEndpoint("selected", "192.0.2.2:10000")
	current.Set(current.Now().Add(time.Minute))
	require.False(t, (processorSelectionStore{processor: p}).Selected("selected"))
	require.Zero(t, p.ActiveCallCount())
}

func callCompletionForTest(p *Processor, key string) *scopedCompletion {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if state := p.calls[key]; state != nil {
		return state.completion
	}
	return nil
}

func TestScopedLiveCompletionUsesChildClockBeforeMediaLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		at := time.Unix(100, 0)
		leftTime, rightTime := &processorClockTestTime{at: at}, &processorClockTestTime{at: at}
		processorFor := func(owner *processorClockTestTime) *Processor {
			return New(Config{ObservationClock: observationclock.NewLive(owner.Now), CallTimeout: time.Hour})
		}
		left, right := processorFor(leftTime), processorFor(rightTime)
		cfg := mediaadmission.DefaultConfig()
		cfg.InterfaceDomains = map[string]mediaadmission.DomainID{"left": 0, "right": 1}
		grace := 5 * time.Second
		adapter, err := NewScopedSourceAdapter(cfg, map[mediaadmission.DomainID]*SourceAdapter{0: NewSourceAdapter(left), 1: NewSourceAdapter(right)}, grace)
		require.NoError(t, err)
		defer adapter.Close()
		for _, child := range []*Processor{left, right} {
			child.AssociateEndpoint("same", "192.0.2.2:10000")
			child.CompleteCall("same")
		}
		call, ok := left.Call("same")
		require.True(t, ok)
		left.mu.RLock()
		oldCompletion := left.calls["same"].completion
		left.mu.RUnlock()
		leftTime.Set(at.Add(grace - time.Nanosecond))
		rightTime.Set(at.Add(-time.Hour))
		time.Sleep(grace)
		synctest.Wait() // Both real scheduling callbacks ran before either owner was due.
		packet := createRTPPacket(t, net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), 20000, 10000)
		resolve := func(iface string) callregistry.MediaResolutionStatus {
			result := adapter.ProcessPacketInfo(capture.PacketInfo{Packet: packet, Interface: iface})
			require.NotNil(t, result)
			defer result.Release()
			return result.GetMediaResolution().Status
		}
		require.Equal(t, callregistry.MediaResolved, resolve("left"))
		leftTime.Set(at.Add(grace))
		_, ok = left.Call("same")
		require.False(t, ok)
		require.Empty(t, adapter.FilterCacheKeyForLifetime("same", "left", call.Lifetime))
		require.Equal(t, callregistry.MediaUnresolved, resolve("left"))
		require.Equal(t, callregistry.MediaResolved, resolve("right"))
		left.AssociateEndpoint("same", "192.0.2.2:10000")
		left.finishCompletionIfDue("same", call.Lifetime, oldCompletion)
		replacement, ok := left.Call("same")
		require.True(t, ok)
		require.NotEqual(t, call.Lifetime, replacement.Lifetime)
		require.Equal(t, callregistry.MediaResolved, resolve("left"))
	})
}
