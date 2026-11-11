package detector

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/signatures"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures/voip"
	"github.com/stretchr/testify/require"
)

func scopedSIP(t *testing.T, s *ScopedSet, domain, timeline string, at time.Time) *scopedDomain {
	t.Helper()
	packet := createTestPacket([]byte("INVITE sip:b@example.test SIP/2.0\r\nCall-ID: scoped\r\nContent-Length: 0\r\n\r\n"))
	packet.Metadata().Timestamp = at
	result, err := s.Detect(domain, timeline, true, at, packet)
	require.NoError(t, err)
	require.Equal(t, "SIP", result.Protocol)
	for key, child := range s.domains {
		if key.namespace == domain && key.timeline.key.name == timeline {
			return child
		}
	}
	return nil
}

func TestScopedSetSharesAllCapsWithoutEvictingSibling(t *testing.T) {
	s, err := NewScopedSet(Limits{1, 1, 1}, nil)
	require.NoError(t, err)
	t.Cleanup(s.Shutdown)
	first := time.Unix(-3600, 3)
	owner := scopedSIP(t, s, "owner", "pass", first)
	require.NotNil(t, owner)
	// SIP itself is deliberately CacheNever. Exercise cache admission separately
	// on the actual child and the same shared budget as classifying protocols.
	owner.detector.cache.Set("seed", &signatures.DetectionResult{Protocol: "retained"})
	before := s.Telemetry()
	require.EqualValues(t, 1, before.FlowEntries)
	require.EqualValues(t, 1, before.CacheEntries)
	require.EqualValues(t, 1, before.SIPIPPairEntries)
	for i := range 50 {
		scopedSIP(t, s, fmt.Sprintf("refused-%d", i), "pass", first)
	}
	after := s.Telemetry()
	require.Equal(t, before.FlowEntries, after.FlowEntries)
	require.Equal(t, before.CacheEntries, after.CacheEntries)
	require.Equal(t, before.SIPIPPairEntries, after.SIPIPPairEntries)
	require.Positive(t, after.FlowPressureEpisodes)
	require.Positive(t, after.SIPIPPairPressureEpisodes)
	require.Same(t, owner, s.domains[owner.key])
	require.Equal(t, "retained", owner.detector.cache.Get("seed").Protocol)
	require.Len(t, s.domains, 1, "refused ephemeral owners must not leak descriptors")
	require.Len(t, s.timelines, 1)
	require.False(t, s.maintenanceStarted, "historical children have no wall maintenance")

	// Advance the shared pass through another domain. At the inclusive deadline,
	// aggregate admission can reclaim expired siblings on that same pass clock.
	newOwner := scopedSIP(t, s, "new", "pass", first.Add(30*time.Minute))
	require.NotNil(t, newOwner)
	require.NotSame(t, owner, newOwner)
	require.EqualValues(t, 1, s.Telemetry().FlowEntries)
	require.EqualValues(t, 1, s.Telemetry().SIPIPPairEntries)
	require.Zero(t, s.Telemetry().CacheEntries)
	require.GreaterOrEqual(t, s.Telemetry().SIPIPPairTTLEvictions, uint64(1))
	s.Shutdown()
	require.Zero(t, s.Telemetry().FlowEntries)
	require.Zero(t, s.Telemetry().CacheEntries)
	require.Zero(t, s.Telemetry().SIPIPPairEntries)
	require.Empty(t, s.domains)
	require.Empty(t, s.timelines)
}

func TestScopedSetClockOwnersPreserveNegativeZeroAndSeparateLive(t *testing.T) {
	var now atomic.Int64
	now.Store(time.Unix(100, 0).UnixNano())
	s, err := NewScopedSet(Limits{8, 8, 8}, func() time.Time { return time.Unix(0, now.Load()) })
	require.NoError(t, err)
	t.Cleanup(s.Shutdown)
	negative := time.Unix(-60, 4)
	child := scopedSIP(t, s, "interface-a", "epoch", negative)
	require.Equal(t, negative, child.key.timeline.clock.Now())
	scopedSIP(t, s, "interface-b", "epoch", time.Unix(0, 0))
	require.Equal(t, time.Unix(0, 0), child.key.timeline.clock.Now())
	scopedSIP(t, s, "interface-a", "epoch", negative)
	require.Equal(t, time.Unix(0, 0), child.key.timeline.clock.Now(), "backward records cannot revive state")
	packet := createTestPacket([]byte("unknown"))
	_, err = s.Detect("interface-a", "epoch", false, negative, packet)
	require.NoError(t, err)
	require.Len(t, s.timelines, 2, "live and historical records with the same epoch never share clocks")
	require.True(t, s.maintenanceStarted)
	require.Equal(t, 1, s.live.Len())
}

func TestScopedSetCacheQuotaRefusesSiblingAndReleasesExpiredEntries(t *testing.T) {
	s, err := NewScopedSet(Limits{4, 1, 4}, nil)
	require.NoError(t, err)
	t.Cleanup(s.Shutdown)
	at := time.Unix(-60, 0)
	first := scopedSIP(t, s, "first", "pass", at)
	second := scopedSIP(t, s, "second", "pass", at)
	set := func(child *scopedDomain, key string) {
		// Match Detect's ownership guard while testing cache admission directly;
		// the reclaimer must not reenter the admitting child's entry lock.
		s.mu.Lock()
		defer s.mu.Unlock()
		s.current = child
		defer func() { s.current = nil }()
		child.detector.cache.Set(key, &signatures.DetectionResult{Protocol: key})
	}
	set(first, "first")
	set(second, "second")
	require.NotNil(t, first.detector.cache.Get("first"))
	require.Nil(t, second.detector.cache.Get("second"))
	require.EqualValues(t, 1, s.Telemetry().CacheEntries)
	require.EqualValues(t, 1, s.Telemetry().CachePressureEpisodes)
	first.key.timeline.clock.Advance(at.Add(5 * time.Minute))
	set(second, "second")
	require.NotNil(t, second.detector.cache.Get("second"))
	require.Nil(t, first.detector.cache.Get("first"))
	require.EqualValues(t, 1, s.Telemetry().CacheEntries)
	require.EqualValues(t, 1, s.Telemetry().CacheExpiredRemovals)
}

func TestScopedSetPairRetentionUsesEachPassClock(t *testing.T) {
	s, err := NewScopedSet(Limits{2, 2, 1}, nil)
	require.NoError(t, err)
	t.Cleanup(s.Shutdown)
	first := time.Time{}
	owner := scopedSIP(t, s, "owner", "old-pass", first)
	require.NotNil(t, owner)
	scopedSIP(t, s, "new", "unrelated-pass", first.Add(48*time.Hour))
	require.EqualValues(t, 1, s.Telemetry().SIPIPPairEntries, "an unrelated pass cannot expire the owner's pair")
	var sip *voip.SIPSignature
	for _, signature := range owner.detector.GetSignatures() {
		if candidate, ok := signature.(*voip.SIPSignature); ok {
			sip = candidate
		}
	}
	require.NotNil(t, sip)
	require.EqualValues(t, 1, sip.SIPIPPairTelemetry().Entries)
}
