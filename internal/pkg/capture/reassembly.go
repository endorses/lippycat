package capture

import (
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	// Reassembly pages are about 1900 bytes in gopacket. These defaults cap a
	// single pathological flow at roughly 190 KiB and all buffered gaps at about
	// 190 MiB while leaving normal SIP messages ample headroom.
	DefaultMaxBufferedPagesPerConnection = 100
	DefaultMaxBufferedPagesTotal         = 100000
)

// TCPAssembler wraps gopacket's connection-aware reassembly.Assembler with the
// behaviour lippycat needs at every feed site:
//
//   - timestamped feed (AssembleWithContext with a per-packet capture context),
//   - serialization (reassembly.Assembler is explicitly NOT concurrency-safe, and
//     lippycat feeds from a processor goroutine while a separate flusher goroutine
//     calls FlushCloseOlderThan — the mutex makes that safe),
//   - the panic-guard that the legacy SafeFlushOlderThan provided (see safeflush.go).
//
// Unlike the legacy tcpassembly.Assembler, reassembly is connection-aware: a
// Stream that returns true from ReassemblyComplete is evicted from the pool, so a
// reused TCP 4-tuple (a new SYN after the prior connection closed) gets a fresh
// Stream instead of having its bytes appended to the stale one. This is what
// fixes SIP-over-TCP port reuse dropping whole connections (RTP-only calls).
type TCPAssembler struct {
	observedAt    time.Time
	observedKnown bool
	mu            sync.Mutex
	pool          *reassembly.StreamPool
	asm           *reassembly.Assembler
	stats         ReassemblyLimitStats
	explicitFlush atomic.Bool
}

// ReassemblyLimitStats reports bounded-retention releases. With finite page
// limits, gopacket releases queued out-of-order data across a missing sequence
// gap instead of retaining pages indefinitely. Its public API does not identify
// whether the per-connection or global limit fired, so these counters report
// the observable release without inventing that attribution.
//
// MissingSequenceBytes are absent sequence-space bytes, not captured payload
// bytes discarded by lippycat.
type ReassemblyLimitStats struct {
	BufferedPageLimitReleases    atomic.Uint64
	MissingSequenceBytes         atomic.Uint64
	NormalDiscontinuities        atomic.Uint64
	NormalMissingBytes           atomic.Uint64
	ExplicitFlushDiscontinuities atomic.Uint64
	ExplicitFlushMissingBytes    atomic.Uint64
	ConflictingOverlapEvents     atomic.Uint64
	ConflictingOverlapBytes      atomic.Uint64
}

// ReassemblyLimitSnapshot is a consistent, copyable view of retention releases.
type ReassemblyLimitSnapshot struct {
	BufferedPageLimitReleases    uint64
	MissingSequenceBytes         uint64
	NormalDiscontinuities        uint64
	NormalMissingBytes           uint64
	ExplicitFlushDiscontinuities uint64
	ExplicitFlushMissingBytes    uint64
	ConflictingOverlapEvents     uint64
	ConflictingOverlapBytes      uint64
}

type observedStreamFactory struct {
	factory       reassembly.StreamFactory
	stats         *ReassemblyLimitStats
	explicitFlush *atomic.Bool
}

func (f observedStreamFactory) New(netFlow, tcpFlow gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	stream := f.factory.New(netFlow, tcpFlow, tcp, ac)
	if stream == nil {
		return nil
	}
	return &observedStream{Stream: stream, stats: f.stats, explicitFlush: f.explicitFlush}
}

type observedStream struct {
	reassembly.Stream
	stats         *ReassemblyLimitStats
	explicitFlush *atomic.Bool
}

// ObservedStreamRetentionBytes accounts the active wrapper descriptor without
// constructing one. Native stream descriptors and allocator caches are separate.
func ObservedStreamRetentionBytes() int { return int(unsafe.Sizeof(observedStream{})) }

func (s *observedStream) ReassembledSG(sg reassembly.ScatterGather, ac reassembly.AssemblerContext) {
	direction, _, _, skip := sg.Info()
	// Explicit age/all flushes can expose gaps too; exclude those so this metric
	// describes forced delivery observed during normal packet assembly. The
	// callback does not say whether a page limit caused the delivery.
	if skip > 0 {
		missing := uint64(skip)
		s.stats.MissingSequenceBytes.Add(missing)
		if s.explicitFlush.Load() {
			s.stats.ExplicitFlushDiscontinuities.Add(1)
			s.stats.ExplicitFlushMissingBytes.Add(missing)
		} else {
			s.stats.BufferedPageLimitReleases.Add(1)
			s.stats.NormalDiscontinuities.Add(1)
			s.stats.NormalMissingBytes.Add(missing)
		}
		s.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.SequenceGap, MissingBytes: skip, Context: ac, Direction: direction})
	}
	s.Stream.ReassembledSG(sg, ac)
}

// ReassemblyDiscontinuity explicitly forwards the optional observer interface;
// embedding reassembly.Stream alone does not preserve it.
func (s *observedStream) ReassemblyDiscontinuity(fault reassembly.Discontinuity) {
	if fault.Reason == reassembly.ConflictingOverlap {
		s.stats.ConflictingOverlapEvents.Add(1)
		s.stats.ConflictingOverlapBytes.Add(uint64(max(0, fault.Bytes)))
	}
	if observer, ok := s.Stream.(reassembly.StreamDiscontinuityObserver); ok {
		observer.ReassemblyDiscontinuity(fault)
	}
}

// CompareRetainedOverlap preserves the optional application ownership hook
// across the observer wrapper, whose embedded Stream does not expose it.
func (s *observedStream) CompareRetainedOverlap(direction reassembly.TCPFlowDirection, sequence reassembly.Sequence, incoming []byte) int {
	if checker, ok := s.Stream.(reassembly.StreamRetainedOverlapChecker); ok {
		return checker.CompareRetainedOverlap(direction, sequence, incoming)
	}
	return 0
}

// NewTCPAssembler creates a reassembly-backed assembler for the given factory.
func NewTCPAssembler(factory reassembly.StreamFactory) *TCPAssembler {
	return NewTCPAssemblerWithLimits(factory, DefaultMaxBufferedPagesPerConnection, DefaultMaxBufferedPagesTotal)
}

// NewTCPAssemblerWithLimits creates an assembler with explicit finite page
// limits. Non-positive values are replaced with the production-safe defaults;
// callers cannot accidentally restore gopacket's unlimited buffering.
func NewTCPAssemblerWithLimits(factory reassembly.StreamFactory, perConnection, total int) *TCPAssembler {
	if perConnection <= 0 {
		perConnection = DefaultMaxBufferedPagesPerConnection
	}
	if total <= 0 {
		total = DefaultMaxBufferedPagesTotal
	}
	a := &TCPAssembler{}
	pool := reassembly.NewStreamPool(observedStreamFactory{
		factory: factory, stats: &a.stats, explicitFlush: &a.explicitFlush,
	})
	asm := reassembly.NewAssembler(pool)
	asm.RejectConflictingOverlaps = true
	asm.MaxBufferedPagesPerConnection = perConnection
	asm.MaxBufferedPagesTotal = total
	a.pool, a.asm = pool, asm
	return a
}

// SetPageRetention installs optional active native page accounting. Existing
// pages keep their original reservation owner until release.
func (a *TCPAssembler) SetPageRetention(retention reassembly.PageRetention) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asm.PageRetention = retention
}

// BufferedPageLimits exposes the active bounds for diagnostics and tests.
func (a *TCPAssembler) BufferedPageLimits() (perConnection, total int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.asm.MaxBufferedPagesPerConnection, a.asm.MaxBufferedPagesTotal
}

// LimitStats returns observable bounded-retention releases. Gopacket does not
// expose whether the per-connection or global page bound caused a release.
func (a *TCPAssembler) LimitStats() ReassemblyLimitSnapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	return ReassemblyLimitSnapshot{
		BufferedPageLimitReleases:    a.stats.BufferedPageLimitReleases.Load(),
		MissingSequenceBytes:         a.stats.MissingSequenceBytes.Load(),
		NormalDiscontinuities:        a.stats.NormalDiscontinuities.Load(),
		NormalMissingBytes:           a.stats.NormalMissingBytes.Load(),
		ExplicitFlushDiscontinuities: a.stats.ExplicitFlushDiscontinuities.Load(),
		ExplicitFlushMissingBytes:    a.stats.ExplicitFlushMissingBytes.Load(),
		ConflictingOverlapEvents:     a.stats.ConflictingOverlapEvents.Load(),
		ConflictingOverlapBytes:      a.stats.ConflictingOverlapBytes.Load(),
	}
}

// OrphanControls counts unmatched ACK/FIN/RST packets discarded before factory
// creation, so teardown remnants cannot reserve a SIP worker or sequence space.
func (a *TCPAssembler) OrphanControls() uint64 { return a.pool.OrphanControls() }

// timestampContext carries a packet's capture timestamp into the assembler so
// FlushCloseOlderThan ages streams by capture time (essential for offline replay),
// not wall-clock time.
type timestampContext struct {
	ci gopacket.CaptureInfo
}

func (c timestampContext) GetCaptureInfo() gopacket.CaptureInfo { return c.ci }

// Assemble feeds a TCP packet to the assembler, tagged with its capture timestamp.
func (a *TCPAssembler) Assemble(netFlow gopacket.Flow, tcp *layers.TCP, ts time.Time) {
	a.AssembleCaptureInfo(netFlow, tcp, gopacket.CaptureInfo{Timestamp: ts})
}

// AssembleCaptureInfo feeds a TCP packet to the assembler while preserving
// caller-owned ancillary context for reassembled application messages.
func (a *TCPAssembler) AssembleCaptureInfo(netFlow gopacket.Flow, tcp *layers.TCP, ci gopacket.CaptureInfo) {
	a.AssembleWithContext(netFlow, tcp, timestampContext{ci: ci})
}

// AssembleWithContext preserves immutable caller context on queued TCP bytes.
// Callers must keep the context and its ancillary values valid until flush.
func (a *TCPAssembler) AssembleWithContext(netFlow gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asm.AssembleWithContext(netFlow, tcp, ac)
}

// AssembleWithRetentionTime preserves per-byte physical capture facts while
// recording an independent page and connection age. The caller owns scoped
// expiry before admission when different timelines share this assembler.
func (a *TCPAssembler) AssembleWithRetentionTime(netFlow gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asm.AssembleWithContextObserved(netFlow, tcp, ac, at)
}

// AssembleWithContextObserved expires idle state before live admission under
// the selected assembler lock. Retention uses a monotonic observation frontier;
// callbacks retain the original context, CaptureInfo and physical freshness.
func (a *TCPAssembler) AssembleWithContextObserved(netFlow gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext, at time.Time, idle time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	at = a.advanceObservationLocked(at)
	a.flushCloseMatchingLocked(at.Add(-idle), nil, true)
	a.asm.AssembleWithContextObserved(netFlow, tcp, ac, at)
}

// FlushObservedAt shares live maintenance ordering with observed admission.
func (a *TCPAssembler) FlushObservedAt(at time.Time, idle time.Duration) (int, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	at = a.advanceObservationLocked(at)
	return a.flushCloseMatchingLocked(at.Add(-idle), nil, true)
}
func (a *TCPAssembler) advanceObservationLocked(at time.Time) time.Time {
	if !a.observedKnown || at.After(a.observedAt) {
		a.observedAt, a.observedKnown = at, true
	}
	return a.observedAt
}

// CloseStream synchronously retires an exact native tuple and namespace without
// flushing queued bytes or affecting another connection. Fault owners must fence
// their interpretation before calling it; callbacks must not reenter this API.
func (a *TCPAssembler) CloseStream(netFlow, transportFlow gopacket.Flow, namespace string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.asm.CloseStream(netFlow, transportFlow, namespace)
}

// MatchesCurrentGeneration snapshots native generation membership without
// changing capture clocks, page ownership or stream lifetime.
func (a *TCPAssembler) MatchesCurrentGeneration(netFlow gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.asm.MatchesCurrentGeneration(netFlow, tcp, ac)
}

// AssembleTCP implements the transitional packet-assembler contract used while
// production composition roots migrate to pipeline.ReassemblyEngine.
func (a *TCPAssembler) AssembleTCP(netFlow gopacket.Flow, tcp *layers.TCP, ts time.Time) error {
	a.Assemble(netFlow, tcp, ts)
	return nil
}

// FlushCloseOlderThan flushes buffered data and closes streams with no activity
// since cutoff. Returns (flushed, closed) counts.
//
// Panic-guard rationale (carried over from SafeFlushOlderThan): a flush panic in
// gopacket leaves the assembler's internal mutex held; recovering would deadlock
// every subsequent Assemble/Flush. Re-panic so the process restarts cleanly.
func (a *TCPAssembler) FlushCloseOlderThan(cutoff time.Time) (flushed, closed int) {
	return a.FlushCloseOlderThanMatching(cutoff, nil)
}

// FlushCloseOlderThanMatching ages matching namespaces under the shared assembler lock.
// A nil predicate matches all. Predicates must not reenter the assembler.
func (a *TCPAssembler) FlushCloseOlderThanMatching(cutoff time.Time, match func(string) bool) (flushed, closed int) {
	return a.flushCloseMatching(cutoff, match, false)
}

// FlushCloseAtOrBeforeMatching is the inclusive capture-time deadline variant.
// It preserves the same serialization, explicit-flush accounting and predicate
// contract as FlushCloseOlderThanMatching. Older APIs remain strict-before.
func (a *TCPAssembler) FlushCloseAtOrBeforeMatching(cutoff time.Time, match func(string) bool) (flushed, closed int) {
	return a.flushCloseMatching(cutoff, match, true)
}

func (a *TCPAssembler) flushCloseMatching(cutoff time.Time, match func(string) bool, inclusive bool) (flushed, closed int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.flushCloseMatchingLocked(cutoff, match, inclusive)
}
func (a *TCPAssembler) flushCloseMatchingLocked(cutoff time.Time, match func(string) bool, inclusive bool) (flushed, closed int) {
	a.explicitFlush.Store(true)
	defer a.explicitFlush.Store(false)
	defer func() {
		if r := recover(); r != nil {
			logger.Error("reassembly.FlushCloseOlderThan panicked; crashing for restart",
				"panic", r,
				"stack", string(debug.Stack()),
			)
			panic(r)
		}
	}()
	if inclusive {
		return a.asm.FlushCloseAtOrBeforeMatching(cutoff, match)
	}
	return a.asm.FlushCloseOlderThanMatching(cutoff, match)
}

// FlushAll flushes and closes every stream regardless of age. Returns the number
// of streams closed. Used at end-of-capture (offline) to drain all streams.
func (a *TCPAssembler) FlushAll() (closed int) { return a.FlushAllMatching(nil) }

// FlushAllMatching drains matching namespaces without retiring other clock domains.
// A nil predicate matches all. Predicates must not reenter the assembler.
func (a *TCPAssembler) FlushAllMatching(match func(string) bool) (closed int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.explicitFlush.Store(true)
	defer a.explicitFlush.Store(false)
	defer func() {
		if r := recover(); r != nil {
			logger.Error("reassembly.FlushAll panicked; crashing for restart",
				"panic", r,
				"stack", string(debug.Stack()),
			)
			panic(r)
		}
	}()
	return a.asm.FlushAllMatching(match)
}
