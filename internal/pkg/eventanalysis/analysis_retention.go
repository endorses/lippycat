package eventanalysis

import (
	"crypto/rand"
	"math"
	"strings"
	"sync"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/counterutil"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
)

// AnalysisRetentionStats describes active logical ownership, not heap RSS or packet
// loss. Empty native caches and independent connection/inventory state are not
// application message retention. Rejected counts refused reservation attempts.
type AnalysisRetentionStats struct {
	// CounterEpoch identifies this ledger lifetime, including runtime Reset.
	CounterEpoch string
	// CountersSaturated means cumulative refusal counts are lower bounds.
	// It never describes Used, Peak or Limit, which remain exact ownership gauges.
	CountersSaturated                                                  bool
	Used, Peak, Limit, Rejected                                        uint64
	WorkspaceRejected, BufferRejected, MetadataRejected, PagesRejected uint64
	DecodeRejected                                                     uint64
}
type analysisRetentionBudget struct {
	mu    sync.Mutex
	stats AnalysisRetentionStats
	// Immutable after construction. Called under mu, and for runtime-owned
	// ledgers under Runtime.mu, to record scalars only; never reenter an owner.
	onRefusal func(saturated bool)
}

func newAnalysisRetentionBudget(limit uint64, onRefusal func(bool)) *analysisRetentionBudget {
	return &analysisRetentionBudget{stats: AnalysisRetentionStats{CounterEpoch: rand.Text(), Limit: limit}, onRefusal: onRefusal}
}

func (b *analysisRetentionBudget) addRefusalCounterLocked(value *uint64) {
	next, overflow := counterutil.Sum(*value, 1)
	*value = next
	b.stats.CountersSaturated = b.stats.CountersSaturated || overflow
}

func (b *analysisRetentionBudget) rejectLocked(kind string) {
	b.addRefusalCounterLocked(&b.stats.Rejected)
	switch kind {
	case "workspace":
		b.addRefusalCounterLocked(&b.stats.WorkspaceRejected)
	case "buffer":
		b.addRefusalCounterLocked(&b.stats.BufferRejected)
	case "metadata":
		b.addRefusalCounterLocked(&b.stats.MetadataRejected)
	case "pages":
		b.addRefusalCounterLocked(&b.stats.PagesRejected)
	case "decode":
		b.addRefusalCounterLocked(&b.stats.DecodeRejected)
	}
	if b.onRefusal != nil {
		b.onRefusal(b.stats.CountersSaturated)
	}
}
func (b *analysisRetentionBudget) reject(kind string) bool {
	if b != nil {
		b.mu.Lock()
		b.rejectLocked(kind)
		b.mu.Unlock()
	}
	return false
}
func (b *analysisRetentionBudget) reserve(n uint64, kind string) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.stats.Limit-b.stats.Used {
		b.rejectLocked(kind)
		return false
	}
	b.stats.Used += n
	b.stats.Peak = max(b.stats.Peak, b.stats.Used)
	return true
}
func (b *analysisRetentionBudget) release(n uint64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if n > b.stats.Used {
		panic("analysis retention release exceeds reservation")
	}
	b.stats.Used -= n
}
func (b *analysisRetentionBudget) snapshot() AnalysisRetentionStats {
	if b == nil {
		return AnalysisRetentionStats{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.stats
}
func (r *Runtime) HTTPRetentionStats() HTTPRetentionStats { return r.httpRetention.snapshot() }

// ReassemblyRetentionStats reports the generic TCP framing owner independently
// of dedicated HTTP/DNS profiles and protocol-specific parser allowances.
func (r *Runtime) ReassemblyRetentionStats() AnalysisRetentionStats {
	return r.reassemblyRetention.snapshot()
}

func contextRetentionBytes(c reassemblyContext) uint64 {
	s := c.source
	n := uint64(2*unsafe.Sizeof(c)+unsafe.Sizeof(any(nil))) + uint64(len(c.identity.UID)+len(c.identity.CommunityID)+len(c.namespace)+len(c.protocolHint)+len(s.NodeID)+len(s.ProducerSessionID)+len(s.CaptureEpoch)+len(s.CaptureSource)+len(s.InterfaceName)+len(s.InputFile)+len(s.CaptureScope)+len(c.scope)+s.ObservationScope.RetainedTextBytes()+s.CheckedEncapsulationScope.RetainedTextBytes())
	n += uint64(len(s.ProcessorNodeIDs)) * uint64(unsafe.Sizeof(""))
	for _, v := range s.ProcessorNodeIDs {
		n += uint64(len(v))
	}
	return n
}

// Before source normalization or namespace encoding, offer space for owned
// context plus the temporary scope/key encodings. The LocalKey encoding uses
// six text lengths, five tagged uint32 fields and two one-byte flags. Source
// fallback fields can add at most the supplied identifier lengths.
func sourceContextReservation(source Source, hint string) uint64 {
	c := reassemblyContext{source: source, protocolHint: hint}
	base := contextRetentionBytes(c)
	text := uint64(source.ObservationScope.RetainedTextBytes() + source.CheckedEncapsulationScope.RetainedTextBytes() + len(source.NodeID) + len(source.ProducerSessionID) + len(source.CaptureEpoch) + len(source.CaptureSource) + len(source.InterfaceName) + len(source.InputFile))
	scopeKey := uint64(len("observation-scope-v1\x00")+6*4+5*5+2) + text
	prefixKey := uint64(len("observation-scope-v1\x00")+6*4+5*5+2) + uint64(source.CheckedEncapsulationScope.RetainedTextBytes())
	namespace := uint64(1+len("event-analysis-scope-v1\x00")+5*4) + scopeKey + prefixKey + uint64(len(source.NodeID)+len(source.CaptureEpoch)+len(source.CaptureSource))
	// Encoding append growth and temporary conversions coexist with final text.
	return base + 4*(text+scopeKey+namespace) + uint64(2*observationscope.MaxEncapsulationLayers)*uint64(unsafe.Sizeof(observationscope.Layer{})) + uint64(reassembly.ConnectionRetentionBytes()) + uint64(capture.ObservedStreamRetentionBytes())
}
func ownedAnalysisSource(s Source) Source {
	s.NodeID = strings.Clone(s.NodeID)
	s.ProducerSessionID = strings.Clone(s.ProducerSessionID)
	s.CaptureEpoch = strings.Clone(s.CaptureEpoch)
	s.CaptureSource = strings.Clone(s.CaptureSource)
	s.InterfaceName = strings.Clone(s.InterfaceName)
	s.InputFile = strings.Clone(s.InputFile)
	s.CaptureScope = events.CaptureScope(strings.Clone(string(s.CaptureScope)))
	if len(s.ProcessorNodeIDs) > 0 {
		ids := make([]string, len(s.ProcessorNodeIDs))
		for i, v := range s.ProcessorNodeIDs {
			ids[i] = strings.Clone(v)
		}
		s.ProcessorNodeIDs = ids
	} else {
		s.ProcessorNodeIDs = nil
	}
	return s
}

func (b *analysisRetentionBudget) ReservePages(count int, ac reassembly.AssemblerContext) bool {
	n := reassembly.PageRetentionBytes(count)
	if n < 0 || count < 0 {
		return b.reject("pages")
	}
	var extra uint64
	if c, ok := ac.(reassemblyContext); ok {
		extra = contextRetentionBytes(c)
	}
	if count > 0 && extra > (math.MaxUint64-uint64(n))/uint64(count) {
		return b.reject("pages")
	}
	return b.reserve(uint64(n)+uint64(count)*extra, "pages")
}
func (b *analysisRetentionBudget) ReleasePages(count int, ac reassembly.AssemblerContext) {
	n := reassembly.PageRetentionBytes(count)
	if n < 0 {
		panic("invalid released analysis page count")
	}
	extra := uint64(0)
	if c, ok := ac.(reassemblyContext); ok {
		extra = contextRetentionBytes(c)
	}
	b.release(uint64(n) + uint64(count)*extra)
}

// prepareFramingStorage preflights every replacement before copying application
// bytes or constructing span arrays. Old and new capacities coexist during copy
// and are both charged. Context slots retain their maximum offered ownership
// envelope; consumed slots are zeroed, and capacity remains charged until EOF.
func (s *applicationStream) prepareFramingStorage(sg reassembly.ScatterGather, available int) bool {
	b := s.runtime.framingRetention()
	if b == nil {
		return true
	}
	marks, ranges := 0, 0
	contextMax := s.retainedContextMax
	reassembly.ForEachCaptureInfo(sg, func(_ int, ci gopacket.CaptureInfo) {
		if c, ok := captureContext(ci); ok {
			marks++
			contextMax = max(contextMax, contextRetentionBytes(c))
		}
	})
	reassembly.ForEachSequenceRange(sg, func(_, _ int, _ reassembly.Sequence) { ranges++ })
	nextCap := func(old, needed int) int {
		if needed <= old {
			return old
		}
		return max(needed, min(maxReassembledApplicationBytes, max(1, old)*2))
	}
	bc := nextCap(cap(s.bufferStorage), len(s.buffer)+available)
	mc := nextCap(cap(s.marks), len(s.marks)+marks)
	rc := nextCap(cap(s.bufferRanges), len(s.bufferRanges)+ranges)
	newBuffer, newMarks, newRanges := uint64(0), uint64(0), uint64(0)
	markSize := uint64(unsafe.Sizeof(reassemblyMark{}))
	if contextMax > math.MaxUint64-markSize || mc > 0 && contextMax+markSize > math.MaxUint64/uint64(mc) {
		return b.reject("metadata")
	}
	if bc != cap(s.bufferStorage) {
		newBuffer = uint64(bc)
	}
	if mc != cap(s.marks) {
		newMarks = uint64(mc) * (uint64(unsafe.Sizeof(reassemblyMark{})) + contextMax)
	} else if contextMax > s.retainedContextMax {
		newMarks = uint64(mc) * (contextMax - s.retainedContextMax)
	}
	if rc != cap(s.bufferRanges) {
		newRanges = uint64(rc) * uint64(unsafe.Sizeof(applicationSequenceRange{}))
	}
	if newMarks > math.MaxUint64-newRanges {
		return b.reject("metadata")
	}
	if !b.reserve(newBuffer, "buffer") {
		return false
	}
	if !b.reserve(newMarks+newRanges, "metadata") {
		b.release(newBuffer)
		return false
	}
	if bc != cap(s.bufferStorage) {
		v := make([]byte, bc)
		copy(v, s.buffer)
		s.buffer = v[:len(s.buffer)]
		s.bufferStorage = v
		b.release(s.retainedBuffer)
		s.retainedBuffer = uint64(bc)
	}
	if mc != cap(s.marks) {
		v := make([]reassemblyMark, len(s.marks), mc)
		copy(v, s.marks)
		s.marks = v
		b.release(s.retainedMarks)
		s.retainedMarks = uint64(mc) * (uint64(unsafe.Sizeof(reassemblyMark{})) + contextMax)
	} else {
		s.retainedMarks += newMarks
	}
	if rc != cap(s.bufferRanges) {
		v := make([]applicationSequenceRange, len(s.bufferRanges), rc)
		copy(v, s.bufferRanges)
		s.bufferRanges = v
		b.release(s.retainedRanges)
		s.retainedRanges = uint64(rc) * uint64(unsafe.Sizeof(applicationSequenceRange{}))
	}
	s.retainedContextMax = contextMax
	return true
}
func fixedConnectionBytes() uint64 {
	return uint64(2*unsafe.Sizeof(applicationStream{})+unsafe.Sizeof(reassemblyFlowKey{})+unsafe.Sizeof((*applicationStream)(nil))) + uint64(reassembly.ConnectionRetentionBytes()) + uint64(capture.ObservedStreamRetentionBytes())
}
func (s *applicationStream) releaseFramingDynamic() {
	if s.runtime == nil || s.runtime.framingRetention() == nil {
		return
	}
	s.runtime.framingRetention().release(s.retainedBuffer + s.retainedMarks + s.retainedRanges)
	s.retainedBuffer, s.retainedMarks, s.retainedRanges, s.retainedContextMax = 0, 0, 0, 0
}

// Compatibility aliases preserve the existing HTTP diagnostics and test surface.
type HTTPRetentionStats = AnalysisRetentionStats
type DNSRetentionStats = AnalysisRetentionStats
type httpRetentionBudget = analysisRetentionBudget

func (r *Runtime) DNSRetentionStats() AnalysisRetentionStats { return r.dnsRetention.snapshot() }

// Dedicated HTTP and DNS completed-message profiles retain their existing
// ledgers, including nil for their explicit zero-limit compatibility mode.
// Generic analysis has its own protocol-neutral framing allowance.
func (r *Runtime) framingRetention() *analysisRetentionBudget {
	if r.httpRetention != nil {
		return r.httpRetention
	}
	if r.dnsRetention != nil {
		return r.dnsRetention
	}
	return r.reassemblyRetention
}
func (s *applicationStream) prepareHTTPStorage(sg reassembly.ScatterGather, available int) bool {
	return s.prepareFramingStorage(sg, available)
}
func (s *applicationStream) releaseHTTPDynamic() { s.releaseFramingDynamic() }
func httpFixedConnectionBytes() uint64           { return fixedConnectionBytes() }
func ownedHTTPSource(s Source) Source            { return ownedAnalysisSource(s) }
