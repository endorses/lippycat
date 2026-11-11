package eventanalysis

import (
	"math"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	tlsparser "github.com/endorses/lippycat/internal/pkg/tls"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// Full backing remains charged after prefix consumption; a suffix's smaller
// cap is not evidence that its original allocation has been detached.
type tlsRetentionState struct {
	payloadBytes, headerBytes, endsBytes, rangesBytes, headerRangesBytes, contextBytes uint64
}

func (s *applicationStream) tlsRetentionBudget() *analysisRetentionBudget {
	if s.runtime == nil {
		return nil
	}
	return s.runtime.reassemblyRetention
}
func tlsStorageCapacity(current, needed int) int {
	if needed <= current {
		return current
	}
	return max(needed, min(maxReassembledApplicationBytes, max(1, current)*2))
}
func tlsTransferredRangeCount(dst, src []applicationSequenceRange, begin, end, base int) int {
	count := len(dst)
	var prior applicationSequenceRange
	if count != 0 {
		prior = dst[count-1]
	}
	for _, span := range src {
		lo, hi := max(begin, span.begin), min(end, span.end)
		if lo >= hi {
			continue
		}
		next := applicationSequenceRange{begin: base + lo - begin, end: base + hi - begin, sequence: span.sequence.Add(lo - span.begin)}
		if count != 0 && prior.end == next.begin && prior.sequence.Add(prior.end-prior.begin) == next.sequence {
			prior.end = next.end
			continue
		}
		count++
		prior = next
	}
	return count
}
func (s *applicationStream) nextTLSContext(mark reassemblyMark) reassemblyMark {
	if !s.tlsContextSet {
		return mark
	}
	next := s.tlsContext
	next.ci = mark.ci
	if mark.ctx.scope == events.CaptureScopeFiltered {
		next.ctx.scope = events.CaptureScopeFiltered
	}
	next.ctx.partial = next.ctx.partial || mark.ctx.partial
	return next
}
func tlsCopyCapacity[T any](prior []T, capacity int) []T {
	next := make([]T, len(prior), capacity)
	copy(next, prior)
	return next
}

func (s *applicationStream) prepareTLSStorage(count int, mark reassemblyMark) bool {
	b := s.tlsRetentionBudget()
	if count < 5 || count > len(s.buffer) {
		return b.reject("buffer")
	}
	if b == nil {
		return true
	}
	payload := count - 5
	if len(s.tlsHandshake) > maxReassembledApplicationBytes-payload || len(s.tlsHeaders) > maxReassembledApplicationBytes-5 {
		return b.reject("buffer")
	}
	rc := tlsTransferredRangeCount(s.tlsRanges, s.bufferRanges, 5, count, len(s.tlsHandshake))
	hc := tlsTransferredRangeCount(s.tlsHeaderRanges, s.bufferRanges, 0, 5, len(s.tlsHeaders))
	if rc > maxReassembledApplicationBytes || hc > maxReassembledApplicationBytes || len(s.tlsHeaderPayloadEnds) >= maxReassembledApplicationBytes {
		return b.reject("metadata")
	}
	capacities := [5]int{
		tlsStorageCapacity(cap(s.tlsHandshake), len(s.tlsHandshake)+payload),
		tlsStorageCapacity(cap(s.tlsHeaders), len(s.tlsHeaders)+5),
		tlsStorageCapacity(cap(s.tlsHeaderPayloadEnds), len(s.tlsHeaderPayloadEnds)+1),
		tlsStorageCapacity(cap(s.tlsRanges), rc),
		tlsStorageCapacity(cap(s.tlsHeaderRanges), hc),
	}
	current := [5]int{cap(s.tlsHandshake), cap(s.tlsHeaders), cap(s.tlsHeaderPayloadEnds), cap(s.tlsRanges), cap(s.tlsHeaderRanges)}
	sizes := [5]uint64{1, 1, uint64(unsafe.Sizeof(int(0))), uint64(unsafe.Sizeof(applicationSequenceRange{})), uint64(unsafe.Sizeof(applicationSequenceRange{}))}
	var claims [5]uint64
	var buffers, metadata uint64
	for i, capacity := range capacities {
		if capacity == current[i] {
			continue
		}
		claims[i] = uint64(capacity) * sizes[i]
		if i < 2 {
			buffers += claims[i]
		} else {
			metadata += claims[i]
		}
	}
	context, ok := smtpRetainedContextBytes(s.nextTLSContext(mark))
	if !ok {
		return b.reject("metadata")
	}
	context = max(context, s.tlsRetentionState.contextBytes)
	growth := context - s.tlsRetentionState.contextBytes
	if growth > math.MaxUint64-metadata {
		return b.reject("metadata")
	}
	metadata += growth
	if !b.reserve(buffers, "buffer") {
		return false
	}
	if !b.reserve(metadata, "metadata") {
		b.release(buffers)
		return false
	}
	r := &s.tlsRetentionState
	if capacities[0] != current[0] {
		s.tlsHandshake = tlsCopyCapacity(s.tlsHandshake, capacities[0])
		b.release(r.payloadBytes)
		r.payloadBytes = claims[0]
	}
	if capacities[1] != current[1] {
		s.tlsHeaders = tlsCopyCapacity(s.tlsHeaders, capacities[1])
		b.release(r.headerBytes)
		r.headerBytes = claims[1]
	}
	if capacities[2] != current[2] {
		s.tlsHeaderPayloadEnds = tlsCopyCapacity(s.tlsHeaderPayloadEnds, capacities[2])
		b.release(r.endsBytes)
		r.endsBytes = claims[2]
	}
	if capacities[3] != current[3] {
		s.tlsRanges = tlsCopyCapacity(s.tlsRanges, capacities[3])
		b.release(r.rangesBytes)
		r.rangesBytes = claims[3]
	}
	if capacities[4] != current[4] {
		s.tlsHeaderRanges = tlsCopyCapacity(s.tlsHeaderRanges, capacities[4])
		b.release(r.headerRangesBytes)
		r.headerRangesBytes = claims[4]
	}
	r.contextBytes = context
	return true
}

func (s *applicationStream) releaseTLSStorage() {
	r := s.tlsRetentionState
	s.tlsHandshake, s.tlsHeaders = nil, nil
	s.tlsHeaderPayloadEnds = nil
	s.tlsRanges, s.tlsHeaderRanges = nil, nil
	s.tlsRecordVersion = 0
	s.tlsContext, s.tlsContextSet = reassemblyMark{}, false
	s.tlsRetentionState = tlsRetentionState{}
	s.tlsRetentionBudget().release(r.payloadBytes + r.headerBytes + r.endsBytes + r.rangesBytes + r.headerRangesBytes + r.contextBytes)
}

func tlsProjectionBytes(m *types.TLSMetadata) (uint64, bool) {
	n := uint64(unsafe.Sizeof(data.TLSMetadata{})) + uint64(unsafe.Sizeof(data.PacketMetadata{})) + uint64(unsafe.Sizeof(events.TLSEvent{}))
	vectors := uint64(len(m.CipherSuites)) + uint64(len(m.Extensions)) + uint64(len(m.SupportedGroups)) + uint64(len(m.SignatureAlgos)) + uint64(len(m.ECPointFormats)) + uint64(len(m.SupportedVersions))
	if vectors > (math.MaxUint64-n)/4 {
		return 0, false
	}
	n += 4 * vectors
	// TLSToProto's ALPN append can retain rounded descriptor capacity; cover two
	// growth generations plus spare slots. Strings borrow parser-owned backing.
	protocols := uint64(len(m.ALPNProtocols))
	const descriptor = uint64(unsafe.Sizeof(""))
	if n > math.MaxUint64-4*descriptor || protocols > (math.MaxUint64-n-4*descriptor)/(4*descriptor) {
		return 0, false
	}
	n += (4*protocols + 4) * descriptor
	// MapTLS formats cipher/curve as six-byte hex strings with bounded fmt work.
	if n > math.MaxUint64-2*(6+64) {
		return 0, false
	}
	n += 2 * (6 + 64)
	return n, true
}

func (s *applicationStream) emitTLSHandshake(count int) bool {
	b := s.tlsRetentionBudget()
	work, ok := tlsparser.HandshakeRetentionBytes(s.tlsHandshake[:count])
	if !ok {
		return b.reject("workspace")
	}
	if !b.reserve(work, "workspace") {
		return false
	}
	defer b.release(work)
	metadata := tlsparser.NewParser().ParseHandshake(s.tlsRecordVersion, s.tlsHandshake[:count])
	if metadata == nil {
		s.consumeTLSHandshake(count)
		s.runtime.stats.Invalid++
		return true
	}
	projection, ok := tlsProjectionBytes(metadata)
	if !ok {
		return b.reject("metadata")
	}
	if !b.reserve(projection, "metadata") {
		return false
	}
	defer b.release(projection)
	// Preserve context/source custody through emission even when consuming the
	// last handshake detaches its framing evidence. Drain release follows emit.
	mark := s.tlsContext
	s.consumeTLSHandshake(count)
	s.emit(mark.ctx, mark.ci, protocolmeta.TLSToProto(metadata), nil, nil)
	return true
}
