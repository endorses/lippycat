package detector

import (
	"container/list"
	"errors"
	"math"
	"sync"
	"time"

	"github.com/endorses/lippycat/internal/pkg/detector/entrybudget"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/detector/signatures"
	"github.com/google/gopacket"
)

type domainBudget struct{ flows, cache, pairs *entrybudget.Counter }

func (b *domainBudget) empty() bool {
	return b.flows.Held() == 0 && b.cache.Held() == 0 && b.pairs.Held() == 0
}

type timelineKey struct {
	name   string
	replay bool
}
type scopedTimeline struct {
	key       timelineKey
	clock     *observationclock.Clock
	refs      uint64
	unclocked bool
}
type domainKey struct {
	namespace string
	timeline  *scopedTimeline
}
type scopedDomain struct {
	key      domainKey
	detector *Detector
	live     *list.Element
}

// ScopedSet owns exact correlation domains and independent capture timelines.
// Configured entry limits are shared across every domain, not multiplied by it.
// All retained state, descriptor admission, expiry and shutdown are serialized.
type ScopedSet struct {
	mu                  sync.Mutex
	limits              Limits
	descriptors         uint64
	timelines           map[timelineKey]*scopedTimeline
	domains             map[domainKey]*scopedDomain
	live                *list.List
	flows, cache, pairs *entrybudget.Pool
	current             *scopedDomain
	retired             Telemetry
	last                Telemetry
	now                 func() time.Time
	done                chan struct{}
	closed              bool
	maintenanceStarted  bool
	wg                  sync.WaitGroup
}

func ValidateScopedLimits(limits Limits) error {
	if err := limits.Validate(); err != nil {
		return err
	}
	total := uint64(1)
	for _, n := range []int{limits.MaxFlows, limits.MaxCacheEntries, limits.MaxSIPIPPairs} {
		if uint64(n) > math.MaxUint64-total {
			return errors.New("aggregate detector descriptor bound overflows")
		}
		total += uint64(n)
	}
	return nil
}
func NewScopedSet(limits Limits, now func() time.Time) (*ScopedSet, error) {
	if err := ValidateScopedLimits(limits); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	s := &ScopedSet{limits: limits, now: now, descriptors: 1 + uint64(limits.MaxFlows) + uint64(limits.MaxCacheEntries) + uint64(limits.MaxSIPIPPairs), timelines: make(map[timelineKey]*scopedTimeline), domains: make(map[domainKey]*scopedDomain), live: list.New(), flows: entrybudget.New(limits.MaxFlows), cache: entrybudget.New(limits.MaxCacheEntries), pairs: entrybudget.New(limits.MaxSIPIPPairs), done: make(chan struct{})}
	for _, pool := range []*entrybudget.Pool{s.flows, s.cache, s.pairs} {
		p := pool
		p.SetReclaimer(func() bool { return s.reclaimExpired(p) })
	}
	return s, nil
}
func (s *ScopedSet) Limits() Limits { return s.limits }

// Detect preserves the timeline's high-water across namespaces and transport
// replacements. Callers supply native per-record admission time when available.
func (s *ScopedSet) Detect(namespace, timeline string, replay bool, at time.Time, packet gopacket.Packet) (*signatures.DetectionResult, error) {
	return s.DetectObserved(namespace, timeline, replay, at, true, packet)
}

// DetectObserved keeps unavailable observation progress separate from the
// packet's effective capture time. A false known flag preserves the existing
// replay high-water and never seeds a new timeline from a placeholder.
func (s *ScopedSet) DetectObserved(namespace, timeline string, replay bool, at time.Time, known bool, packet gopacket.Packet) (*signatures.DetectionResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("scoped detector is closed")
	}
	tk := timelineKey{timeline, replay}
	t := s.timelines[tk]
	if t == nil {
		clock := observationclock.NewLive(s.now)
		if replay {
			clock = observationclock.NewReplay()
		}
		t = &scopedTimeline{key: tk, clock: clock}
		s.timelines[tk] = t
	}
	if known {
		// Every namespace on this timeline may retain unclocked classifications.
		// Clear them together before introducing the first real capture timestamp.
		if t.unclocked {
			for _, domain := range s.domains {
				if domain.key.timeline == t {
					domain.detector.clearUnclockedAnalysis()
					s.removeIfEmpty(domain)
				}
			}
			t.unclocked = false
			// Removing every empty child may retire the descriptor. Keep the same
			// just-established timeline while admitting the current observation.
			s.timelines[tk] = t
		}
		t.clock.Advance(at)
	} else if replay && !t.clock.Known() {
		t.unclocked = true
	}
	key := domainKey{namespace, t}
	d := s.domains[key]
	if d == nil {
		if uint64(len(s.domains)) >= s.descriptors {
			if t.refs == 0 {
				delete(s.timelines, tk)
			}
			return nil, errors.New("scoped detector descriptor bound exceeded")
		}
		budget := &domainBudget{s.flows.Counter(), s.cache.Counter(), s.pairs.Counter()}
		detector, err := newWithClockBudget(s.limits, t.clock, true, budget)
		if err != nil {
			if t.refs == 0 {
				delete(s.timelines, tk)
			}
			return nil, err
		}
		d = &scopedDomain{key: key, detector: registerDefaultSignatures(detector)}
		s.domains[key] = d
		t.refs++
		if !replay {
			d.live = s.live.PushBack(d)
			s.startMaintenanceLocked()
		}
	}
	s.current = d
	defer func() { s.current = nil; s.removeIfEmpty(d) }()
	before := d.detector.Telemetry()
	result := d.detector.DetectObserved(at, known, packet)
	s.observeSamples(before, d.detector.Telemetry())
	return result, nil
}
func (s *ScopedSet) observeSamples(before, after Telemetry) {
	if after.FlowEvictions != before.FlowEvictions {
		s.last.FlowLastEvictionBatchSize = after.FlowLastEvictionBatchSize
		s.last.FlowLastEvictionDurationNs = after.FlowLastEvictionDurationNs
	}
	if after.CacheEvictions != before.CacheEvictions {
		s.last.CacheLastEvictionBatchSize = after.CacheLastEvictionBatchSize
		s.last.CacheLastEvictionDurationNs = after.CacheLastEvictionDurationNs
	}
}
func (s *ScopedSet) removeIfEmpty(d *scopedDomain) {
	if !d.detector.shared.empty() {
		return
	}
	addTelemetryCounters(&s.retired, d.detector.Telemetry())
	d.detector.Shutdown()
	delete(s.domains, d.key)
	if d.live != nil {
		s.live.Remove(d.live)
	}
	t := d.key.timeline
	t.refs--
	if t.refs == 0 {
		delete(s.timelines, t.key)
	}
}

// Full aggregate admission may reclaim expired siblings using their own already
// established timeline. It never advances replay from wall time or steals a
// valid entry from another domain. The current entry lock is deliberately skipped.
func (s *ScopedSet) reclaimExpired(pool *entrybudget.Pool) bool {
	before := pool.Used()
	for _, d := range s.domains {
		if d == s.current {
			continue
		}
		now := d.key.timeline.clock.Now()
		d.detector.forceMaintainAt(now)
		s.removeIfEmpty(d)
		if pool.Used() < before {
			return true
		}
	}
	return false
}
func (d *Detector) forceMaintainAt(now time.Time) {
	d.cache.mu.Lock()
	d.cache.cleanupExpiredBatchLocked(now, cacheCleanupBatchSize)
	d.cache.mu.Unlock()
	d.flows.cleanupExpired(now, flowCleanupBatchSize)
	for _, sig := range d.GetSignatures() {
		if owner, ok := sig.(interface{ SweepSIPIPPairs() int }); ok {
			owner.SweepSIPIPPairs()
		}
	}
}
func (s *ScopedSet) startMaintenanceLocked() {
	if s.maintenanceStarted {
		return
	}
	s.maintenanceStarted = true
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(cacheCleanupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-s.done:
				return
			case <-ticker.C:
				s.mu.Lock()
				if s.closed {
					s.mu.Unlock()
					return
				}
				count := min(64, s.live.Len())
				for range count {
					front := s.live.Front()
					if front == nil {
						break
					}
					d := front.Value.(*scopedDomain)
					s.live.MoveToBack(front)
					d.detector.maintainAt(d.key.timeline.clock.Now())
					s.removeIfEmpty(d)
				}
				s.mu.Unlock()
			}
		}
	}()
}
func (s *ScopedSet) Shutdown() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.done)
	}
	s.mu.Unlock()
	s.wg.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.domains {
		addTelemetryCounters(&s.retired, d.detector.Telemetry())
		d.detector.Shutdown()
	}
	clear(s.domains)
	clear(s.timelines)
	s.live.Init()
}
func saturatedAdd(a, b uint64) uint64 {
	if b > math.MaxUint64-a {
		return math.MaxUint64
	}
	return a + b
}
func addTelemetryCounters(a *Telemetry, b Telemetry) {
	a.FlowEvictions = saturatedAdd(a.FlowEvictions, b.FlowEvictions)
	a.CacheEvictions = saturatedAdd(a.CacheEvictions, b.CacheEvictions)
	a.FlowExpiredRemovals = saturatedAdd(a.FlowExpiredRemovals, b.FlowExpiredRemovals)
	a.CacheExpiredRemovals = saturatedAdd(a.CacheExpiredRemovals, b.CacheExpiredRemovals)
	a.FlowPressureEpisodes = saturatedAdd(a.FlowPressureEpisodes, b.FlowPressureEpisodes)
	a.CachePressureEpisodes = saturatedAdd(a.CachePressureEpisodes, b.CachePressureEpisodes)
	a.SIPIPPairTTLEvictions = saturatedAdd(a.SIPIPPairTTLEvictions, b.SIPIPPairTTLEvictions)
	a.SIPIPPairCapEvictions = saturatedAdd(a.SIPIPPairCapEvictions, b.SIPIPPairCapEvictions)
	a.SIPIPPairPressureEpisodes = saturatedAdd(a.SIPIPPairPressureEpisodes, b.SIPIPPairPressureEpisodes)
}
func (s *ScopedSet) Telemetry() Telemetry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.retired
	for _, d := range s.domains {
		addTelemetryCounters(&out, d.detector.Telemetry())
	}
	out.FlowEntries = s.flows.Used()
	out.CacheEntries = s.cache.Used()
	out.SIPIPPairEntries = s.pairs.Used()
	out.SIPIPPairMaxEntries = uint64(s.limits.MaxSIPIPPairs)
	out.FlowLastEvictionBatchSize = s.last.FlowLastEvictionBatchSize
	out.FlowLastEvictionDurationNs = s.last.FlowLastEvictionDurationNs
	out.CacheLastEvictionBatchSize = s.last.CacheLastEvictionBatchSize
	out.CacheLastEvictionDurationNs = s.last.CacheLastEvictionDurationNs
	return out
}
