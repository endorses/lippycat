//go:build processor || tap || all

package source

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/callregistry"
	"github.com/endorses/lippycat/internal/pkg/capture"
	voipprocessor "github.com/endorses/lippycat/internal/pkg/voip/processor"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func TestNativeRTPAttributionCountersSaturateWithinSourceLifetime(t *testing.T) {
	for _, test := range []struct {
		name    string
		counter func(*AtomicStats) *atomic.Uint64
		record  func(*AtomicStats)
		value   func(Stats) uint64
	}{
		{"unresolved", func(s *AtomicStats) *atomic.Uint64 { return &s.rtpOwnershipUnresolved }, func(s *AtomicStats) { s.AddRTPResolution(callregistry.MediaUnresolved) }, func(s Stats) uint64 { return s.RTPOwnershipUnresolved }},
		{"ambiguous", func(s *AtomicStats) *atomic.Uint64 { return &s.rtpOwnershipAmbiguous }, func(s *AtomicStats) { s.AddRTPResolution(callregistry.MediaAmbiguous) }, func(s Stats) uint64 { return s.RTPOwnershipAmbiguous }},
		{"suppressed", func(s *AtomicStats) *atomic.Uint64 { return &s.identityInheritanceSuppressed }, (*AtomicStats).AddIdentityInheritanceSuppressed, func(s Stats) uint64 { return s.IdentityInheritanceSuppressed }},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newLocalAtomicStats()
			epoch := s.Snapshot().CounterEpoch
			require.NotEmpty(t, epoch)
			test.counter(s).Store(math.MaxUint64 - 1)
			test.record(s)
			exact := s.Snapshot()
			require.Equal(t, uint64(math.MaxUint64), test.value(exact))
			require.False(t, exact.CountersSaturated)
			s.AddRTPResolution(callregistry.MediaResolved)
			s.AddRTPResolution(callregistry.MediaResolutionStatus(255))
			require.False(t, s.Snapshot().CountersSaturated, "resolved/unknown values do not imply exceptional outcomes")
			test.record(s)
			overflow := s.Snapshot()
			require.Equal(t, uint64(math.MaxUint64), test.value(overflow))
			require.True(t, overflow.CountersSaturated)
			require.Equal(t, epoch, overflow.CounterEpoch)
			require.True(t, overflow.CountersSaturatedKnown)
			require.Zero(t, overflow.PacketsCaptured)
			require.Zero(t, overflow.PacketsDropped, "attribution outcomes are not additional packet losses")
			require.False(t, exact.CountersSaturated, "earlier source observations remain detached")
			other := newLocalAtomicStats().Snapshot()
			require.NotEqual(t, epoch, other.CounterEpoch)
			require.False(t, other.CountersSaturated)
		})
	}
	legacy := NewAtomicStats()
	legacy.rtpOwnershipUnresolved.Store(math.MaxUint64)
	legacy.AddRTPResolution(callregistry.MediaUnresolved)
	snapshot := legacy.Snapshot()
	require.Equal(t, uint64(math.MaxUint64), snapshot.RTPOwnershipUnresolved)
	require.Empty(t, snapshot.CounterEpoch, "foreign/legacy receipt collectors do not acquire capture epochs")
	require.False(t, snapshot.CountersSaturatedKnown)
}

func TestNativeRTPAttributionCounterSnapshotBarrier(t *testing.T) {
	s := newLocalAtomicStats()
	s.rtpOwnershipUnresolved.Store(math.MaxUint64 - 8)
	s.rtpOwnershipAmbiguous.Store(math.MaxUint64 - 8)
	s.identityInheritanceSuppressed.Store(math.MaxUint64 - 8)
	var wg sync.WaitGroup
	var overflowObserved atomic.Bool
	for range 4 {
		wg.Go(func() {
			for i := range 100 {
				s.AddRTPResolution(callregistry.MediaUnresolved)
				s.AddRTPResolution(callregistry.MediaAmbiguous)
				s.AddIdentityInheritanceSuppressed()
				if i >= 9 {
					overflowObserved.Store(true)
				}
			}
		})
	}
	for range 1000 {
		observed := overflowObserved.Load()
		snapshot := s.Snapshot()
		if observed {
			require.True(t, snapshot.CountersSaturated, "a completed positive-overflow update cannot publish an exact observation")
			require.Equal(t, uint64(math.MaxUint64), snapshot.RTPOwnershipUnresolved)
			require.Equal(t, uint64(math.MaxUint64), snapshot.RTPOwnershipAmbiguous)
			require.Equal(t, uint64(math.MaxUint64), snapshot.IdentityInheritanceSuppressed)
		}
		require.NotEmpty(t, snapshot.CounterEpoch)
		require.Zero(t, snapshot.PacketsDropped)
	}
	wg.Wait()
	snapshot := s.Snapshot()
	require.True(t, snapshot.CountersSaturated)
	require.Equal(t, uint64(math.MaxUint64), snapshot.RTPOwnershipUnresolved)
	require.Equal(t, uint64(math.MaxUint64), snapshot.RTPOwnershipAmbiguous)
	require.Equal(t, uint64(math.MaxUint64), snapshot.IdentityInheritanceSuppressed)
}

func TestNativeRTPAttributionActualMediaBoundary(t *testing.T) {
	for _, state := range []string{"unresolved", "ambiguous", "resolved"} {
		t.Run(state, func(t *testing.T) {
			s := nativeCounterSource(t)
			s.config.BatchSize = 16
			filter := phase2Filter(phase2SIPMatcher, func(gopacket.Packet) (bool, []string) { return true, []string{"direct-media"} })
			config := voipprocessor.DefaultConfig()
			config.ApplicationFilter = filter
			config.NeedFilterIDs = true
			processor := voipprocessor.New(config)
			t.Cleanup(processor.Close)
			s.voipProcessor = voipprocessor.NewSourceAdapter(processor)
			s.appFilter = filter
			epoch := s.Stats().CounterEpoch
			setup := []capture.PacketInfo{}
			switch state {
			case "ambiguous":
				for _, call := range []string{"rtp-attribution-a", "rtp-attribution-b"} {
					setup = append(setup, phase0UDPPacket(t, phase0MediaIP, "192.0.2.20", 5060, 5060, phase0SIPPayload("INVITE", call, true)))
				}
				s.stats.rtpOwnershipAmbiguous.Store(math.MaxUint64 - 1)
				s.stats.identityInheritanceSuppressed.Store(math.MaxUint64 - 1)
			case "unresolved":
				s.stats.rtpOwnershipUnresolved.Store(math.MaxUint64 - 1)
				s.stats.identityInheritanceSuppressed.Store(math.MaxUint64 - 1)
			case "resolved":
				setup = append(setup, phase0SIPPacket(t, "INVITE", true))
			}
			for _, info := range setup {
				s.processCapturedPacket(info, nil)
			}
			s.processCapturedPacket(phase0RTPPacket(t), nil)
			exact := s.Stats()
			require.False(t, exact.CountersSaturated)
			if state != "resolved" {
				require.Equal(t, uint64(math.MaxUint64), exact.IdentityInheritanceSuppressed)
			}
			s.processCapturedPacket(phase0RTPPacket(t), nil)
			final := s.Stats()
			require.Equal(t, epoch, final.CounterEpoch)
			require.Equal(t, state != "resolved", final.CountersSaturated)
			switch state {
			case "unresolved":
				require.Equal(t, uint64(math.MaxUint64), final.RTPOwnershipUnresolved)
				require.Zero(t, final.RTPOwnershipAmbiguous)
			case "ambiguous":
				require.Equal(t, uint64(math.MaxUint64), final.RTPOwnershipAmbiguous)
				require.Zero(t, final.RTPOwnershipUnresolved)
			case "resolved":
				require.Zero(t, final.RTPOwnershipUnresolved)
				require.Zero(t, final.RTPOwnershipAmbiguous)
				require.Zero(t, final.IdentityInheritanceSuppressed)
			}
			require.Zero(t, final.PacketsDropped, "exceptional attribution does not manufacture a dropped packet")
			s.sendBatch()
			batch := <-s.Batches()
			require.Len(t, batch.Envelopes, len(setup)+2, "direct packet selection remains authoritative")
			require.Equal(t, final.CounterEpoch, batch.Stats.CounterEpoch)
			require.Equal(t, final.CountersSaturated, batch.Stats.GetCountersSaturated())
			batch.RunAfterProcess()
		})
	}
}
