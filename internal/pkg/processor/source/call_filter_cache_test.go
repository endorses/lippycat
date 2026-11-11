package source

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/voip/capturepolicy"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

func cacheOrderKeys(t *testing.T, c *callFilterCache) []string {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var keys []string
	var previous *cachedFilterOrder
	for node := c.oldest; node != nil; node = node.next {
		require.Less(t, len(keys), c.maxSize, "linked metadata must never exceed configured live entries")
		require.Same(t, previous, node.previous)
		require.Same(t, node, c.entries[node.key])
		keys = append(keys, node.key)
		previous = node
	}
	require.Len(t, c.entries, len(keys))
	require.Same(t, previous, c.newest)
	return keys
}

func TestCallFilterCacheOrderMetadataStaysBoundedThroughChurn(t *testing.T) {
	clock := observationclock.NewReplay()
	at := clock.Advance(time.Unix(500, 0))
	cache := newCallFilterCacheWithClock(2, clock)
	for i := 0; i < 20000; i++ {
		key := fmt.Sprint(i)
		cache.Store(key, cachedFilterIDs{storedAt: at, filterIDs: []string{"selected"}})
		cache.Delete(key)
		if i%500 == 0 {
			require.Empty(t, cacheOrderKeys(t, cache))
		}
	}
	require.Empty(t, cacheOrderKeys(t, cache))
	cache.Store("one", cachedFilterIDs{storedAt: at})
	cache.Store("two", cachedFilterIDs{storedAt: at})
	cache.Store("one", cachedFilterIDs{storedAt: at.Add(time.Second)})
	require.Equal(t, []string{"one", "two"}, cacheOrderKeys(t, cache), "successful refresh preserves original FIFO position")
	cache.Store("three", cachedFilterIDs{storedAt: at})
	require.Equal(t, []string{"two", "three"}, cacheOrderKeys(t, cache))
	cache.Delete("two")
	cache.Store("two", cachedFilterIDs{storedAt: at})
	cache.Store("four", cachedFilterIDs{storedAt: at})
	require.Equal(t, []string{"two", "four"}, cacheOrderKeys(t, cache), "removed descriptors cannot evict reused keys")
}

func TestCallFilterCacheOwnsKeysIDsAndProofsAndClearsRemovedNodes(t *testing.T) {
	clock := observationclock.NewReplay()
	at := clock.Advance(time.Unix(500, 0))
	cache := newCallFilterCacheWithClock(2, clock)
	backing := strings.Repeat("x", 8192) + "call-key"
	key := backing[len(backing)-8:]
	idBacking := strings.Repeat("y", 8192) + "filter-id"
	id := idBacking[len(idBacking)-9:]
	proof := capturepolicy.FilterSelectionProof{id: {1}}
	ids := []string{id}
	cache.Store(key, cachedFilterIDs{storedAt: at, filterIDs: ids, proof: proof})
	node := cache.entries[key]
	require.NotSame(t, unsafe.StringData(key), unsafe.StringData(node.key))
	require.NotSame(t, unsafe.StringData(id), unsafe.StringData(node.value.filterIDs[0]))
	for ownedID := range node.value.proof {
		require.NotSame(t, unsafe.StringData(id), unsafe.StringData(ownedID))
	}
	proof[id] = [32]byte{2}
	ids[0] = "replaced"
	first, ok := cache.Load(key)
	require.True(t, ok)
	require.Equal(t, []string{id}, first.filterIDs)
	require.Equal(t, [32]byte{1}, first.proof[id])
	first.filterIDs[0] = "consumer-mutated"
	first.proof[id] = [32]byte{3}
	again, ok := cache.Load(key)
	require.True(t, ok)
	require.Equal(t, []string{id}, again.filterIDs)
	require.Equal(t, [32]byte{1}, again.proof[id])
	cache.Delete(key)
	require.Equal(t, cachedFilterOrder{}, *node, "removed node must release all key/proof/id referents")
	require.Empty(t, cacheOrderKeys(t, cache))
}

type cacheClockProofFilter struct {
	sourcePolicyFilter
	directID string
}

func (f *cacheClockProofFilter) MatchPacketWithSelectionProof(gopacket.Packet) (bool, []string, capturepolicy.FilterSelectionProof) {
	return true, []string{f.directID}, capturepolicy.FilterSelectionProof{f.directID: {1}}
}
func (*cacheClockProofFilter) CurrentSelection(proof capturepolicy.FilterSelectionProof) (bool, []string) {
	var ids []string
	for id := range proof {
		ids = append(ids, id)
	}
	return len(ids) > 0, ids
}

func TestLocalCallSelectionReplayDeadlineAndFreshDirectSelection(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{"not-opened"}})
	t.Cleanup(s.radiusProcessor.Close)
	require.True(t, s.ObservationClock().Replay(), "standalone finite source must own a replay timeline")
	at := time.Unix(100, 0)
	s.advancePacketObservation(capture.PacketInfo{ObservationTime: at, ObservationTimeKnown: true})
	filter := &cacheClockProofFilter{directID: "old"}
	s.SetApplicationFilter(filter)
	s.storeCallSelection("call", []string{"old"}, nil)
	s.advancePacketObservation(capture.PacketInfo{ObservationTime: at.Add(callFilterCacheTTL - time.Nanosecond), ObservationTimeKnown: true})
	require.Equal(t, []string{"old"}, s.cachedFilterIDsForCall("call"))
	s.SetPacketDemand(func() bool { return false })
	// Expiry precedes even the demand-free path, without touching packet layers.
	s.processCapturedPacket(capture.PacketInfo{Packet: &untouchedDemandPacket{}, ObservationTime: at.Add(callFilterCacheTTL), ObservationTimeKnown: true}, nil)
	require.Empty(t, s.cachedFilterIDsForCall("call"))
	require.Empty(t, cacheOrderKeys(t, s.callFilterCache))
	s.advancePacketObservation(capture.PacketInfo{ObservationTime: at.Add(time.Second), ObservationTimeKnown: true})
	require.Empty(t, s.cachedFilterIDsForCall("call"), "backward observation cannot resurrect expired selection")
	filter.directID = "fresh"
	s.storeCallSelection("call", []string{"fresh"}, nil)
	require.Equal(t, []string{"fresh"}, s.cachedFilterIDsForCall("call"), "fresh direct authority remains independent of expired inherited proof")
	cached, ok := s.callFilterCache.Load("call")
	require.True(t, ok)
	require.Equal(t, at.Add(callFilterCacheTTL), cached.storedAt)
	require.NotContains(t, cached.proof, "old")
}

func TestLocalCallSelectionLiveClockIgnoresPacketTimeAndClockReplacement(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{})
	t.Cleanup(s.radiusProcessor.Close)
	require.False(t, s.ObservationClock().Replay())
	now := time.Unix(100, 0)
	clock := observationclock.NewLive(func() time.Time { return now })
	s.callFilterCache.Store("old-basis", cachedFilterIDs{storedAt: time.Now()})
	require.NoError(t, s.SetObservationClock(clock))
	require.Zero(t, s.callFilterCache.Len(), "replacing the default clock cannot reinterpret retained timestamps")
	require.Error(t, s.SetObservationClock(observationclock.NewLive(nil)))
	s.storeCallSelection("call", []string{"selected"}, nil)
	s.advancePacketObservation(capture.PacketInfo{ObservationTime: time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC), ObservationTimeKnown: true})
	require.Equal(t, []string{"selected"}, s.cachedFilterIDsForCall("call"))
	now = now.Add(callFilterCacheTTL)
	require.Empty(t, s.cachedFilterIDsForCall("call"), "lookup expires at the inclusive live deadline without waiting for janitor")
	now = now.Add(-time.Hour)
	require.Empty(t, s.cachedFilterIDsForCall("call"))
}

func TestCallFilterCacheConcurrentChurnKeepsExactBoundedOrder(t *testing.T) {
	clock := observationclock.NewReplay()
	at := clock.Advance(time.Unix(100, 0))
	cache := newCallFilterCacheWithClock(7, clock)
	var workers sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		workers.Add(1)
		go func(worker int) {
			defer workers.Done()
			for i := 0; i < 1000; i++ {
				key := fmt.Sprintf("%d/%d", worker, i%11)
				cache.Store(key, cachedFilterIDs{storedAt: at, filterIDs: []string{"id"}, proof: capturepolicy.FilterSelectionProof{"id": {1}}})
				cache.Load(key)
				if i%3 == 0 {
					cache.Delete(key)
				}
			}
		}(worker)
	}
	workers.Wait()
	require.LessOrEqual(t, cache.Len(), 7)
	cacheOrderKeys(t, cache)
	clock.Advance(at.Add(callFilterCacheTTL))
	cache.Expire()
	require.Empty(t, cacheOrderKeys(t, cache))
}

func TestCallFilterCacheExpiresBeforeRefreshWithoutHistoricalEviction(t *testing.T) {
	clock := observationclock.NewReplay()
	at := clock.Advance(time.Unix(100, 0))
	cache := newCallFilterCacheWithClock(2, clock)
	cache.Store("old", cachedFilterIDs{storedAt: at, filterIDs: []string{"prior"}})
	clock.Advance(at.Add(time.Minute))
	cache.Store("other", cachedFilterIDs{storedAt: clock.Now()})
	oldNode := cache.entries["old"]
	clock.Advance(at.Add(callFilterCacheTTL))
	cache.Store("old", cachedFilterIDs{storedAt: clock.Now(), filterIDs: []string{"fresh"}})
	require.Equal(t, cachedFilterOrder{}, *oldNode, "expired node must be retired before accepting replacement")
	require.Equal(t, []string{"other", "old"}, cacheOrderKeys(t, cache))
	value, ok := cache.Load("old")
	require.True(t, ok)
	require.Equal(t, []string{"fresh"}, value.filterIDs)
	cache.Store("new", cachedFilterIDs{storedAt: clock.Now()})
	require.Equal(t, []string{"old", "new"}, cacheOrderKeys(t, cache))
}

type callCacheEOFFinisher struct {
	source  *LocalSource
	at      time.Time
	checked bool
	t       *testing.T
}

func (*callCacheEOFFinisher) AssemblePacket(capture.PacketInfo) bool { return false }
func (f *callCacheEOFFinisher) FinishCapture(context.Context) error {
	require.True(f.t, f.at.Equal(f.source.ObservationClock().Now()))
	require.Empty(f.t, f.source.cachedFilterIDsForCall("selected"), "excluded EOF tail must expire call selection before native finalization")
	require.Empty(f.t, cacheOrderKeys(f.t, f.source.callFilterCache))
	f.checked = true
	return nil
}
func TestLocalCallSelectionExcludedEOFUsesStandaloneReplayClock(t *testing.T) {
	at := time.Unix(100, 0)
	tail := at.Add(callFilterCacheTTL)
	path := finiteLocalFile(t, false, at, tail)
	s := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BPFFilter: "tcp", BatchSize: 1})
	require.True(t, s.ObservationClock().Replay())
	s.ObservationClock().Advance(at)
	s.storeCallSelection("selected", []string{"id"}, nil)
	require.Equal(t, []string{"id"}, s.cachedFilterIDsForCall("selected"))
	finisher := &callCacheEOFFinisher{source: s, at: tail, t: t}
	s.SetTCPAssembler(finisher)
	_, done := finiteLocalStart(t, s)
	require.Empty(t, finiteLocalCollect(t, s))
	require.NoError(t, finiteLocalResult(t, done))
	require.True(t, finisher.checked)
}
