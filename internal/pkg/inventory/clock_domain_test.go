package inventory

import (
	"crypto/sha256"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

func TestClockDomainsSeparateInventoryDedupAndExpiry(t *testing.T) {
	cfg := policy()
	cfg.Retention = time.Minute
	tracker, err := New(cfg)
	require.NoError(t, err)
	conn := connection(17)
	proof := Evidence{Host: events.EvidenceUDPBidirectional}
	replay := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
	live := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	require.Len(t, tracker.ObserveDomain(clockdomain.Replay, "same-scope", replay, conn, proof), 2)
	require.Len(t, tracker.ObserveDomain(clockdomain.Live, "same-scope", live, conn, proof), 2)
	require.Equal(t, 4, tracker.Stats().Entries)
	require.Equal(t, 1, tracker.Stats().Scopes)
	require.Empty(t, tracker.ObserveScopedDomain(clockdomain.Replay, sha256.Sum256([]byte("same-scope")), replay.Add(time.Second), conn, proof))
	tracker.ExpireIdleDomain(clockdomain.Live, live.Add(time.Minute))
	require.Equal(t, 2, tracker.Stats().Entries)
	require.Empty(t, tracker.ObserveDomain(clockdomain.Replay, "same-scope", replay.Add(2*time.Second), conn, proof))
	tracker.AdvanceDomain(clockdomain.Live, live.Add(time.Hour))
	require.Equal(t, 2, tracker.Stats().Entries)
	tracker.AdvanceDomain(clockdomain.Replay, replay.Add(time.Minute))
	require.Zero(t, tracker.Stats().Entries)
}

func TestClockDomainsInventoryKnownZeroAndSelectiveReset(t *testing.T) {
	tracker, err := New(policy())
	require.NoError(t, err)
	conn := connection(17)
	proof := Evidence{Host: events.EvidenceUDPBidirectional}
	require.Empty(t, tracker.Observe("scope", time.Time{}, conn, proof), "legacy unavailable-zero remains unqualified")
	require.Len(t, tracker.ObserveDomain(clockdomain.Replay, "scope", time.Time{}, conn, proof), 2)
	require.Len(t, tracker.ObserveDomain(clockdomain.Live, "scope", time.Unix(100, 0), conn, proof), 2)
	tracker.ResetDomain(clockdomain.Replay)
	require.Equal(t, 2, tracker.Stats().Entries)
	require.Empty(t, tracker.ObserveDomain(clockdomain.Live, "scope", time.Unix(101, 0), conn, proof))
	require.Len(t, tracker.ObserveDomain(clockdomain.Replay, "scope", time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), conn, proof), 2)
	before := tracker.Stats()
	tracker.AdvanceDomain(clockdomain.Domain(255), time.Now())
	tracker.ResetDomain(clockdomain.Domain(255))
	require.Equal(t, before, tracker.Stats())
	tracker.Reset()
	require.Zero(t, tracker.Stats().Bytes)
	require.Zero(t, tracker.Stats().Scopes)
}

func TestClockDomainsInventoryShareGlobalAndPerScopeCapacity(t *testing.T) {
	for _, sameScope := range []bool{false, true} {
		cfg := policy()
		cfg.MaxEntries = 2
		cfg.MaxBytes = 2 * EntryBytes
		cfg.MaxEntriesPerScope = 2
		cfg.MaxBytesPerScope = 2 * EntryBytes
		tracker, err := New(cfg)
		require.NoError(t, err)
		conn := connection(17)
		proof := Evidence{Host: events.EvidenceUDPBidirectional}
		replayScope, liveScope := "scope-replay", "scope-live"
		if sameScope {
			liveScope = replayScope
		}
		require.Len(t, tracker.ObserveDomain(clockdomain.Replay, replayScope, time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC), conn, proof), 2)
		require.Len(t, tracker.ObserveDomain(clockdomain.Live, liveScope, time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), conn, proof), 2)
		stats := tracker.Stats()
		require.Equal(t, 2, stats.Entries)
		require.Equal(t, 2*EntryBytes, stats.Bytes)
		require.EqualValues(t, 2, stats.Evicted)
		if sameScope {
			require.EqualValues(t, 2, stats.ScopeEvicted)
			require.Equal(t, 1, stats.Scopes)
		}
		tracker.ResetDomain(clockdomain.Replay)
		require.Equal(t, 2, tracker.Stats().Entries, "global FIFO pressure already retired replay regardless of its future date")
		require.LessOrEqual(t, int64(unsafe.Sizeof(entry{}))+int64(unsafe.Sizeof(key{}))+int64(unsafe.Sizeof(scopeState{})), EntryBytes)
	}
}

func TestClockDomainsInventoryIdleDoesNotQuarantineOrderedCapture(t *testing.T) {
	cfg := policy()
	cfg.Retention = time.Minute
	tracker, err := New(cfg)
	require.NoError(t, err)
	conn := connection(17)
	proof := Evidence{Host: events.EvidenceUDPBidirectional}
	at := time.Unix(100, 0)
	tracker.AdvanceDomain(clockdomain.Live, at)
	tracker.ExpireIdleDomain(clockdomain.Live, at.Add(2*time.Second))
	require.Len(t, tracker.ObserveDomain(clockdomain.Live, "scope", at.Add(time.Second), conn, proof), 2)
	require.Zero(t, tracker.Stats().Late)
	tracker.ExpireIdleDomain(clockdomain.Live, at.Add(2*time.Minute))
	require.Empty(t, tracker.ObserveDomain(clockdomain.Live, "other-scope", at.Add(30*time.Second), conn, proof))
	require.Positive(t, tracker.Stats().Late)
	require.Len(t, tracker.ObserveDomain(clockdomain.Replay, "scope", time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC), conn, proof), 2)
}

func TestClockDomainsInventoryConcurrentOwnersRemainShared(t *testing.T) {
	tracker, err := New(policy())
	require.NoError(t, err)
	var wg sync.WaitGroup
	for _, domain := range []clockdomain.Domain{clockdomain.Live, clockdomain.Replay} {
		wg.Add(1)
		go func(domain clockdomain.Domain) {
			defer wg.Done()
			at := time.Date(0, 1, 1, 0, 0, 0, 0, time.UTC)
			if domain == clockdomain.Live {
				at = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
			}
			for n := 0; n < 20; n++ {
				tracker.ObserveDomain(domain, "scope", at.Add(time.Duration(n)*time.Second), connection(17), Evidence{Host: events.EvidenceUDPBidirectional})
				tracker.ExpireIdleDomain(domain, at.Add(time.Duration(n)*time.Second))
			}
		}(domain)
	}
	wg.Wait()
	require.Equal(t, 4, tracker.Stats().Entries)
	require.Equal(t, 1, tracker.Stats().Scopes)
}

func TestNativeInventoryDedupSharesCapacityWithTransportAndReplay(t *testing.T) {
	cfg := policy()
	cfg.MaxEntries, cfg.MaxEntriesPerScope = 3, 3
	cfg.MaxBytes, cfg.MaxBytesPerScope = 3*EntryBytes, 3*EntryBytes
	tr, err := New(cfg)
	require.NoError(t, err)
	conn, proof := connection(17), Evidence{Host: events.EvidenceUDPBidirectional}
	times := []time.Time{time.Time{}, time.Unix(1000, 0), time.Unix(10, 0)}
	domains := []clockdomain.Domain{clockdomain.NativeLiveFlow, clockdomain.Live, clockdomain.Replay}
	for i, domain := range domains {
		require.Len(t, tr.ObserveDomain(domain, "same", times[i], conn, proof), 2)
		require.Empty(t, tr.ObserveDomain(domain, "same", times[i], conn, proof))
		require.LessOrEqual(t, tr.Stats().Bytes, 3*EntryBytes)
	}
	s := tr.Stats()
	require.Equal(t, 3, s.Entries)
	require.Equal(t, 1, s.Scopes)
	require.EqualValues(t, 3, s.ScopeEvicted)
	require.EqualValues(t, 6, s.Deduplicated)
	tr.ResetDomain(clockdomain.NativeLiveFlow)
	require.Equal(t, 3, tr.Stats().Entries, "shared pressure already evicted both native entries")
	tr.ExpireIdleDomain(clockdomain.Live, times[1].Add(cfg.Retention))
	require.Equal(t, 2, tr.Stats().Entries)
	tr.ResetDomain(clockdomain.Replay)
	require.Zero(t, tr.Stats().Bytes)
	require.Empty(t, tr.ownedClocks)
}
