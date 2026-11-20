//go:build hunter || all

package forwarding

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	hunterstats "github.com/endorses/lippycat/internal/pkg/hunter/stats"
	"github.com/endorses/lippycat/internal/pkg/voip"
	"github.com/stretchr/testify/require"
)

type directRTPAttributionProcessor struct {
	mu           sync.Mutex
	recorder     func(uint64, uint64, uint64)
	polls        atomic.Uint64
	asyncRelease <-chan struct{}
	asyncDone    chan struct{}
}

func (p *directRTPAttributionProcessor) SetRTPAttributionRecorder(recorder func(uint64, uint64, uint64)) {
	p.mu.Lock()
	p.recorder = recorder
	p.mu.Unlock()
}

func (p *directRTPAttributionProcessor) ProcessPacket(capture.PacketInfo) bool {
	p.mu.Lock()
	record := p.recorder
	p.mu.Unlock()
	if record != nil {
		record(1, 0, 1)
	}
	if p.asyncRelease != nil {
		go func() {
			defer close(p.asyncDone)
			<-p.asyncRelease
			record(0, 1, 1)
		}()
	}
	return false
}

func (p *directRTPAttributionProcessor) RTPAttributionStats() voip.RTPAttributionStats {
	p.polls.Add(1)
	return voip.RTPAttributionStats{OwnershipUnresolved: 999, OwnershipAmbiguous: 999, InheritanceSuppressed: 999, CountersSaturated: true}
}

type legacyRTPAttributionProcessor struct{ polls atomic.Uint64 }

func (*legacyRTPAttributionProcessor) ProcessPacket(capture.PacketInfo) bool { return false }
func (p *legacyRTPAttributionProcessor) RTPAttributionStats() voip.RTPAttributionStats {
	p.polls.Add(1)
	return voip.RTPAttributionStats{OwnershipUnresolved: 2, OwnershipAmbiguous: 3, InheritanceSuppressed: 5, CountersSaturated: true}
}

func runRTPAttributionPacket(t *testing.T, collector StatsCollector, processor PacketProcessor) *Manager {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	buffer := capture.NewPacketBuffer(ctx, 2)
	m := New(Config{BatchTimeout: time.Hour}, collector, testPacketBufferProvider{buffer}, ctx, nil)
	m.SetPacketProcessor(processor)
	var wg sync.WaitGroup
	wg.Add(1)
	go m.ForwardPackets(&wg)
	t.Cleanup(func() { cancel(); buffer.Close(); wg.Wait(); m.Wait(); require.NoError(t, m.Close()) })
	require.True(t, buffer.Send(sipPacketInfo(t)))
	drain, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	require.NoError(t, buffer.Drain(drain), "consumer barrier joins actual packet processing")
	buffer.CloseInputs()
	wg.Wait()
	return m
}

func TestRTPAttributionDirectBindingSurvivesManagerReplacementWithoutPolling(t *testing.T) {
	c := hunterstats.New()
	epoch := c.ToProto(0).CounterEpoch
	release := make(chan struct{})
	p := &directRTPAttributionProcessor{asyncRelease: release, asyncDone: make(chan struct{})}
	released := false
	t.Cleanup(func() {
		if !released {
			close(release)
		}
		select {
		case <-p.asyncDone:
		case <-time.After(time.Second):
			t.Error("asynchronous attribution worker did not finish")
		}
	})
	m := runRTPAttributionPacket(t, c, p)
	require.True(t, m.rtpAttributionDirect)
	require.NoError(t, m.Close())
	require.EqualValues(t, 1, c.ToProto(0).RtpOwnershipUnresolved)
	require.Zero(t, p.polls.Load(), "direct recorder must not also replace totals from a local snapshot")
	next := &directRTPAttributionProcessor{}
	m2 := runRTPAttributionPacket(t, c, next)
	require.True(t, m2.rtpAttributionDirect)
	close(release)
	released = true
	select {
	case <-p.asyncDone:
	case <-time.After(time.Second):
		t.Fatal("old asynchronous outcome did not finish")
	}
	s := c.ToProto(0)
	require.EqualValues(t, 2, s.RtpOwnershipUnresolved)
	require.EqualValues(t, 1, s.RtpOwnershipAmbiguous)
	require.EqualValues(t, 3, s.IdentityInheritanceSuppressed)
	require.False(t, s.GetCountersSaturated(), "the unused fallback snapshot cannot mark the source")
	require.Equal(t, epoch, s.CounterEpoch)
	require.Zero(t, next.polls.Load())
	require.Zero(t, s.PacketsDropped)
}

func TestRTPAttributionLegacyProviderStillPublishesSnapshotAndMarker(t *testing.T) {
	c := hunterstats.New()
	p := &legacyRTPAttributionProcessor{}
	m := runRTPAttributionPacket(t, c, p)
	require.False(t, m.rtpAttributionDirect)
	require.EqualValues(t, 1, p.polls.Load())
	s := c.ToProto(0)
	require.EqualValues(t, 2, s.RtpOwnershipUnresolved)
	require.EqualValues(t, 3, s.RtpOwnershipAmbiguous)
	require.EqualValues(t, 5, s.IdentityInheritanceSuppressed)
	require.True(t, s.GetCountersSaturated())
}

type legacyRTPAttributionStats struct {
	flowStats
	unresolved, ambiguous, suppressed uint64
	saturated                         bool
}

func (s *legacyRTPAttributionStats) SetRTPAttribution(unresolved, ambiguous, suppressed uint64) {
	s.unresolved, s.ambiguous, s.suppressed = unresolved, ambiguous, suppressed
}
func (s *legacyRTPAttributionStats) MarkCountersSaturated() { s.saturated = true }

func TestRTPAttributionBindingRequiresAdditiveCollector(t *testing.T) {
	s := &legacyRTPAttributionStats{}
	p := &directRTPAttributionProcessor{}
	m := runRTPAttributionPacket(t, s, p)
	require.False(t, m.rtpAttributionDirect)
	require.Nil(t, p.recorder, "legacy collector must not receive an invalid callback binding")
	require.EqualValues(t, 1, p.polls.Load())
	require.EqualValues(t, 999, s.unresolved)
	require.EqualValues(t, 999, s.ambiguous)
	require.EqualValues(t, 999, s.suppressed)
	require.True(t, s.saturated)
}
