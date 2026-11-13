//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"encoding/binary"
	"math"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
)

// StreamDisposition distinguishes framing from interpretation. Opaque records
// carry no cleartext handshake authority. Invalid framing is terminal for the
// direction; callers must not search later bytes for a new record boundary.
type StreamDisposition uint8

const (
	StreamPending StreamDisposition = iota
	StreamAccepted
	StreamOpaque
	StreamInvalid
	StreamRejected
)

// NextRecord checks a record boundary without allocating or parsing Hello fields.
// maxBytes is the caller's existing application bound, not a new TLS default.
func NextRecord(buffer []byte, maxBytes int) (int, StreamDisposition) {
	if len(buffer) < 5 {
		return 0, StreamPending
	}
	size := int(binary.BigEndian.Uint16(buffer[3:5])) + 5
	version := binary.BigEndian.Uint16(buffer[1:3])
	if maxBytes < 5 || size > maxBytes || buffer[0] < 20 || buffer[0] > 24 || version < VersionSSL30 || version > VersionTLS13 || buffer[0] == RecordTypeHandshake && size > 16384+5 {
		return 0, StreamInvalid
	}
	if len(buffer) < size {
		return 0, StreamPending
	}
	if buffer[0] != RecordTypeHandshake || size == 5 {
		return size, StreamOpaque
	}
	return size, StreamAccepted
}

// StreamRange maps a retained byte interval to its original TCP sequence.
// Offsets refer to the associated payload/header buffer, never synthetic packets.
type StreamRange struct {
	Begin, End int
	Sequence   reassembly.Sequence
}

// StreamRangeSource borrows the caller's current TCP buffer ranges without a
// conversion allocation. Only ranges intersecting the supplied record are used.
type StreamRangeSource interface {
	RangeCount() int
	Range(int) StreamRange
}

// StreamBudget preserves the caller's shared allowance and rejection categories.
// Implementations must reserve before allocation and permit zero reservations.
type StreamBudget interface {
	ReserveTLS(uint64, string) bool
	ReleaseTLS(uint64)
	RejectTLS(string) bool
}

// StreamHooks are invocation-scoped: the framer never retains callback closures.
// Merge and ContextBytes describe caller-owned provenance, not parser authority.
type StreamHooks[C any] struct {
	MaxBytes     int
	Budget       StreamBudget
	Merge        func(C, C) C
	ContextBytes func(C) (uint64, bool)
	Emit         func(StreamMessage[C]) bool
}

// StreamMessage is borrowed only until Emit returns. VisitRanges includes every
// contributing record header, including a header shared with a later handshake.
// Receivers retaining evidence must precharge and copy it before returning.
type StreamMessage[C any] struct {
	Handshake        []byte
	RecordVersion    uint16
	Context          C
	payload, headers []StreamRange
	headerBytes      int
}

func (m StreamMessage[C]) VisitRanges(visit func(StreamRange)) {
	for _, r := range m.headers {
		if r.Begin >= m.headerBytes {
			break
		}
		r.End = min(r.End, m.headerBytes)
		if r.Begin < r.End {
			visit(r)
		}
	}
	for _, r := range m.payload {
		if r.Begin >= len(m.Handshake) {
			break
		}
		r.End = min(r.End, len(m.Handshake))
		if r.Begin < r.End {
			visit(r)
		}
	}
}

// StreamRetention records full backing claims even after prefix consumption.
type StreamRetention struct{ PayloadBytes, HeaderBytes, EndsBytes, RangesBytes, HeaderRangesBytes, ContextMarksBytes, ContextBytes uint64 }

type streamRecordContext[C any] struct {
	value C
	bytes uint64
}

// StreamFramer owns one direction's pending cleartext handshake evidence. Its
// zero value is usable. State fields expose borrowed diagnostics; callers must
// not mutate them while Feed or a callback is active. All calls are serialized
// by the enclosing stream owner, just like the native assembler callbacks.
type StreamFramer[C any] struct {
	Handshake, Headers   []byte
	Ranges, HeaderRanges []StreamRange
	HeaderPayloadEnds    []int
	RecordVersion        uint16
	Context              C
	ContextSet           bool
	Retention            StreamRetention
	contexts             []streamRecordContext[C]
	terminal             StreamDisposition
}

func (f *StreamFramer[C]) PendingBytes() int { return len(f.Handshake) + len(f.Headers) }
func streamCapacity(current, needed, limit int) int {
	if needed <= current {
		return current
	}
	doubled := limit
	if current <= limit/2 {
		doubled = max(1, current) * 2
	}
	return max(needed, min(limit, doubled))
}
func streamAppendRange(dst []StreamRange, r StreamRange) []StreamRange {
	if r.Begin >= r.End {
		return dst
	}
	if len(dst) > 0 {
		p := &dst[len(dst)-1]
		if p.End == r.Begin && p.Sequence.Add(p.End-p.Begin) == r.Sequence {
			p.End = r.End
			return dst
		}
	}
	return append(dst, r)
}
func streamTransfer(dst []StreamRange, src StreamRangeSource, begin, end, base int) []StreamRange {
	if src == nil {
		return dst
	}
	for i := 0; i < src.RangeCount(); i++ {
		r := src.Range(i)
		lo, hi := max(begin, r.Begin), min(end, r.End)
		if lo < hi {
			dst = streamAppendRange(dst, StreamRange{base + lo - begin, base + hi - begin, r.Sequence.Add(lo - r.Begin)})
		}
	}
	return dst
}
func streamRangeCount(dst []StreamRange, src StreamRangeSource, begin, end, base int) int {
	count := len(dst)
	var prior StreamRange
	if count > 0 {
		prior = dst[count-1]
	}
	if src == nil {
		return count
	}
	for i := 0; i < src.RangeCount(); i++ {
		r := src.Range(i)
		lo, hi := max(begin, r.Begin), min(end, r.End)
		if lo >= hi {
			continue
		}
		next := StreamRange{base + lo - begin, base + hi - begin, r.Sequence.Add(lo - r.Begin)}
		if count > 0 && prior.End == next.Begin && prior.Sequence.Add(prior.End-prior.Begin) == next.Sequence {
			prior.End = next.End
			continue
		}
		count++
		prior = next
	}
	return count
}
func streamCopy[T any](old []T, capacity int) []T {
	next := make([]T, len(old), capacity)
	copy(next, old)
	return next
}
func streamReserve(b StreamBudget, n uint64, kind string) bool {
	return b == nil || b.ReserveTLS(n, kind)
}
func streamRelease(b StreamBudget, n uint64) {
	if b != nil {
		b.ReleaseTLS(n)
	}
}
func streamReject(b StreamBudget, kind string) bool {
	if b != nil {
		return b.RejectTLS(kind)
	}
	return false
}
func (f *StreamFramer[C]) nextContext(mark C, h StreamHooks[C]) C {
	if !f.ContextSet || h.Merge == nil {
		return mark
	}
	return h.Merge(f.Context, mark)
}

// PrepareRecord precharges all replacement backing (old and new coexist), range
// vectors and retained context before any copy. Feed uses this same path.
func (f *StreamFramer[C]) PrepareRecord(count int, ranges StreamRangeSource, mark C, h StreamHooks[C]) bool {
	if count < 5 || h.MaxBytes < 5 || f.PendingBytes() > h.MaxBytes || count > h.MaxBytes-f.PendingBytes() || count-5 > h.MaxBytes-len(f.Handshake) || len(f.Headers) > h.MaxBytes-5 {
		return streamReject(h.Budget, "buffer")
	}
	rc := streamRangeCount(f.Ranges, ranges, 5, count, len(f.Handshake))
	hc := streamRangeCount(f.HeaderRanges, ranges, 0, 5, len(f.Headers))
	if rc > h.MaxBytes || hc > h.MaxBytes || len(f.HeaderPayloadEnds) >= h.MaxBytes {
		return streamReject(h.Budget, "metadata")
	}
	current := [6]int{cap(f.Handshake), cap(f.Headers), cap(f.HeaderPayloadEnds), cap(f.Ranges), cap(f.HeaderRanges), cap(f.contexts)}
	needed := [6]int{len(f.Handshake) + count - 5, len(f.Headers) + 5, len(f.HeaderPayloadEnds) + 1, rc, hc, len(f.contexts) + 1}
	sizes := [6]uint64{1, 1, uint64(unsafe.Sizeof(int(0))), uint64(unsafe.Sizeof(StreamRange{})), uint64(unsafe.Sizeof(StreamRange{})), uint64(unsafe.Sizeof(streamRecordContext[C]{}))}
	var capacities [6]int
	var claims [6]uint64
	var buffers, metadata uint64
	for i := range current {
		capacities[i] = streamCapacity(current[i], needed[i], h.MaxBytes)
		if capacities[i] == current[i] {
			continue
		}
		if uint64(capacities[i]) > math.MaxUint64/sizes[i] {
			return streamReject(h.Budget, "metadata")
		}
		claims[i] = uint64(capacities[i]) * sizes[i]
		target := &metadata
		if i < 2 {
			target = &buffers
		}
		if claims[i] > math.MaxUint64-*target {
			return streamReject(h.Budget, "metadata")
		}
		*target += claims[i]
	}
	contextBytes := uint64(0)
	if h.ContextBytes != nil {
		var ok bool
		contextBytes, ok = h.ContextBytes(mark)
		if !ok {
			return streamReject(h.Budget, "metadata")
		}
	}
	for _, record := range f.contexts {
		if record.bytes > math.MaxUint64-contextBytes {
			return streamReject(h.Budget, "metadata")
		}
		contextBytes += record.bytes
	}
	contextBytes = max(contextBytes, f.Retention.ContextBytes)
	growth := contextBytes - f.Retention.ContextBytes
	if growth > math.MaxUint64-metadata {
		return streamReject(h.Budget, "metadata")
	}
	metadata += growth
	if !streamReserve(h.Budget, buffers, "buffer") {
		return false
	}
	if !streamReserve(h.Budget, metadata, "metadata") {
		streamRelease(h.Budget, buffers)
		return false
	}
	r := &f.Retention
	if capacities[0] != current[0] {
		f.Handshake = streamCopy(f.Handshake, capacities[0])
		streamRelease(h.Budget, r.PayloadBytes)
		r.PayloadBytes = claims[0]
	}
	if capacities[1] != current[1] {
		f.Headers = streamCopy(f.Headers, capacities[1])
		streamRelease(h.Budget, r.HeaderBytes)
		r.HeaderBytes = claims[1]
	}
	if capacities[2] != current[2] {
		f.HeaderPayloadEnds = streamCopy(f.HeaderPayloadEnds, capacities[2])
		streamRelease(h.Budget, r.EndsBytes)
		r.EndsBytes = claims[2]
	}
	if capacities[3] != current[3] {
		f.Ranges = streamCopy(f.Ranges, capacities[3])
		streamRelease(h.Budget, r.RangesBytes)
		r.RangesBytes = claims[3]
	}
	if capacities[4] != current[4] {
		f.HeaderRanges = streamCopy(f.HeaderRanges, capacities[4])
		streamRelease(h.Budget, r.HeaderRangesBytes)
		r.HeaderRangesBytes = claims[4]
	}
	if capacities[5] != current[5] {
		f.contexts = streamCopy(f.contexts, capacities[5])
		streamRelease(h.Budget, r.ContextMarksBytes)
		r.ContextMarksBytes = claims[5]
	}
	r.ContextBytes = contextBytes
	return true
}

// Feed accepts exactly one complete record. It does not own a TCP assembler or
// input queue. Rejected callbacks leave pending evidence intact until Close.
func (f *StreamFramer[C]) Feed(record []byte, ranges StreamRangeSource, mark C, h StreamHooks[C]) StreamDisposition {
	if f.terminal == StreamInvalid || f.terminal == StreamRejected {
		return f.terminal
	}
	size, status := NextRecord(record, h.MaxBytes)
	if status == StreamInvalid {
		f.terminal = status
		return status
	}
	if status == StreamPending {
		return status
	}
	if size != len(record) {
		f.terminal = StreamInvalid
		return StreamInvalid
	}
	if status == StreamOpaque {
		// RFC 8446 section 5.1 forbids interleaving other record types
		// within a fragmented handshake. Compatibility CCS is kept separate:
		// recognizing it here does not establish negotiated TLS state.
		if len(f.Handshake) != 0 && (record[0] == RecordTypeApplicationData || record[0] == RecordTypeAlert || record[0] == RecordTypeHeartbeat) {
			f.terminal = StreamInvalid
			return StreamInvalid
		}
		return status
	}
	if !f.PrepareRecord(size, ranges, mark, h) {
		f.terminal = StreamRejected
		return StreamRejected
	}
	f.HeaderRanges = streamTransfer(f.HeaderRanges, ranges, 0, 5, len(f.Headers))
	f.Headers = append(f.Headers, record[:5]...)
	f.HeaderPayloadEnds = append(f.HeaderPayloadEnds, len(f.Handshake)+size-5)
	contextBytes := uint64(0)
	if h.ContextBytes != nil {
		contextBytes, _ = h.ContextBytes(mark)
	}
	f.contexts = append(f.contexts, streamRecordContext[C]{mark, contextBytes})
	f.Ranges = streamTransfer(f.Ranges, ranges, 5, size, len(f.Handshake))
	if len(f.Handshake) == 0 {
		f.RecordVersion = binary.BigEndian.Uint16(record[1:3])
	}
	f.Handshake = append(f.Handshake, record[5:]...)
	f.Context = f.nextContext(mark, h)
	f.ContextSet = true
	for len(f.Handshake) >= 4 {
		end := 4 + (int(f.Handshake[1]) << 16) + (int(f.Handshake[2]) << 8) + int(f.Handshake[3])
		if end > h.MaxBytes {
			f.terminal = StreamInvalid
			return StreamInvalid
		}
		if len(f.Handshake) < end {
			break
		}
		if h.Emit == nil || !h.Emit(f.Message(end)) {
			f.terminal = StreamRejected
			return StreamRejected
		}
		f.Consume(end, h)
	}
	if len(f.Handshake) == 0 {
		f.Close(h.Budget)
	}
	return StreamAccepted
}

// Message borrows one complete pending message and its exact contributing ranges.
func (f *StreamFramer[C]) Message(count int) StreamMessage[C] {
	headers := 0
	start := 0
	for _, end := range f.HeaderPayloadEnds {
		if start >= count {
			break
		}
		headers += 5
		start = end
	}
	return StreamMessage[C]{f.Handshake[:count], f.RecordVersion, f.Context, f.Ranges, f.HeaderRanges, headers}
}

// Consume retires semantic ownership, but retains the full allocation claim
// until replacement or Close. Shared headers stay while any successor needs them.
func (f *StreamFramer[C]) Consume(count int, h StreamHooks[C]) {
	f.Handshake = f.Handshake[count:]
	f.Ranges = streamTrim(f.Ranges, count)
	drop := 0
	for drop < len(f.HeaderPayloadEnds) && f.HeaderPayloadEnds[drop] <= count {
		drop++
	}
	var zero C
	f.Context, f.ContextSet = zero, false
	clear(f.contexts[:drop])
	f.contexts = f.contexts[drop:]
	liveBytes := uint64(0)
	for _, record := range f.contexts {
		liveBytes += record.bytes
		if !f.ContextSet || h.Merge == nil {
			f.Context = record.value
		} else {
			f.Context = h.Merge(f.Context, record.value)
		}
		f.ContextSet = true
	}
	streamRelease(h.Budget, f.Retention.ContextBytes-liveBytes)
	f.Retention.ContextBytes = liveBytes
	if drop == len(f.HeaderPayloadEnds) {
		f.Headers, f.HeaderRanges, f.HeaderPayloadEnds = nil, nil, nil
		f.RecordVersion = 0
		return
	}
	f.HeaderPayloadEnds = f.HeaderPayloadEnds[drop:]
	for i := range f.HeaderPayloadEnds {
		f.HeaderPayloadEnds[i] -= count
	}
	f.Headers = f.Headers[5*drop:]
	f.RecordVersion = binary.BigEndian.Uint16(f.Headers[1:3])
	f.HeaderRanges = streamTrim(f.HeaderRanges, 5*drop)
}
func streamTrim(ranges []StreamRange, count int) []StreamRange {
	kept := ranges[:0]
	for _, r := range ranges {
		if r.End <= count {
			continue
		}
		if r.Begin < count {
			r.Sequence = r.Sequence.Add(count - r.Begin)
			r.Begin = count
		}
		r.Begin -= count
		r.End -= count
		kept = append(kept, r)
	}
	return kept
}

// Finish reports incomplete cleartext evidence without inventing an EOF message.
// The owner still calls Close once all callbacks/evidence consumers have joined.
func (f *StreamFramer[C]) Finish() StreamDisposition {
	if f.terminal == StreamInvalid || f.terminal == StreamRejected {
		return f.terminal
	}
	if f.PendingBytes() != 0 {
		return StreamPending
	}
	return StreamAccepted
}
func (f *StreamFramer[C]) Close(b StreamBudget) {
	r := f.Retention
	*f = StreamFramer[C]{}
	streamRelease(b, r.PayloadBytes+r.HeaderBytes+r.EndsBytes+r.RangesBytes+r.HeaderRangesBytes+r.ContextMarksBytes+r.ContextBytes)
}
func (f *StreamFramer[C]) CompareRetainedOverlap(sequence reassembly.Sequence, incoming []byte) int {
	return streamCompare(f.Handshake, f.Ranges, sequence, incoming) + streamCompare(f.Headers, f.HeaderRanges, sequence, incoming)
}
func streamCompare(buffer []byte, ranges []StreamRange, sequence reassembly.Sequence, incoming []byte) int {
	differing := 0
	for _, span := range ranges {
		offset := sequence.Difference(span.Sequence)
		inputOffset, retainedOffset := offset, 0
		if inputOffset < 0 {
			if offset <= -(span.End - span.Begin) {
				continue
			}
			inputOffset, retainedOffset = 0, -offset
		}
		if inputOffset >= len(incoming) || retainedOffset >= span.End-span.Begin {
			continue
		}
		n := min(len(incoming)-inputOffset, span.End-span.Begin-retainedOffset)
		for i, b := range buffer[span.Begin+retainedOffset : span.Begin+retainedOffset+n] {
			if b != incoming[inputOffset+i] {
				differing++
			}
		}
	}
	return differing
}
