package voip

import (
	"bufio"
	"math"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/sipretention"
	"github.com/google/gopacket"
)

// sipRetainedRange borrows the original owned SG copy. It follows bytes through
// the queue, reader and parser until discard or semantic admission; it is not a
// retransmission history.
type sipRetainedRange struct {
	begin, end int64
	sequence   reassembly.Sequence
	data       []byte
	owner      *sipChunkOwnership
	original   *tcpOriginalMarker
}

type sipChunkOwnership struct {
	lease *sipretention.Lease
	spans int
}

func releaseSIPSpan(span sipRetainedRange) {
	span.original.release(1)
	releaseSIPChunkSpan(span.owner)
}

func releaseSIPChunkSpan(owner *sipChunkOwnership) {
	if owner == nil {
		return
	}
	owner.spans--
	if owner.spans == 0 {
		owner.lease.Release()
	}
}

func (s *bufferedSIPStream) ensureRetainedCapacityLocked(needed int) bool {
	if needed <= cap(s.retained) {
		return true
	}
	return s.replaceRetainedCapacityLocked(needed)
}

func (s *bufferedSIPStream) replaceRetainedCapacityLocked(needed int) bool {
	if needed < 0 || uint64(needed) > math.MaxUint64/uint64(unsafe.Sizeof(sipRetainedRange{})) {
		return false
	}
	claim, err := s.factory.retentionOwner().TryReserve(0, uint64(needed)*uint64(unsafe.Sizeof(sipRetainedRange{})))
	if err != nil {
		return false
	}
	next := make([]sipRetainedRange, len(s.retained), needed)
	copy(next, s.retained)
	s.retainedMetadata.Release()
	s.retainedMetadata, s.retained = claim, next
	return true
}

func (s *bufferedSIPStream) retainChunk(sg reassembly.ScatterGather, data []byte, claims ...*sipretention.Lease) int64 {
	root := s.connection()
	root.retainedMu.Lock()
	defer root.retainedMu.Unlock()
	begin := s.retainedNext
	count := 0
	reassembly.ForEachSequenceRange(sg, func(int, int, reassembly.Sequence) { count++ })
	if s.retainedNext < 0 || uint64(len(data)) > math.MaxInt64-uint64(s.retainedNext) || count > math.MaxInt-len(s.retained) || !s.ensureRetainedCapacityLocked(len(s.retained)+count) {
		root.fenceIntegrity()
		return -1
	}
	var owner *sipChunkOwnership
	if len(claims) > 0 && claims[0] != nil {
		owner = &sipChunkOwnership{lease: claims[0], spans: count}
	}
	s.retainedNext += int64(len(data))
	if count == 0 {
		if len(claims) > 0 {
			claims[0].Release()
		}
		return begin
	}
	appendSpan := func(lo, hi int, seq reassembly.Sequence, original *tcpOriginalMarker) {
		if original != nil && original.lease.Owner() != s.factory.retentionOwner() {
			original = nil
		}
		original.hold(1)
		s.retained = append(s.retained, sipRetainedRange{
			begin: begin + int64(lo), end: begin + int64(hi), sequence: seq, data: data[lo:hi],
			owner: owner, original: original,
		})
	}
	if s.factory != nil {
		if _, withOriginals := s.factory.handler.(tcpOriginalSIPMessageHandler); withOriginals &&
			reassembly.ForEachSequenceCaptureRange(sg, func(lo, hi int, seq reassembly.Sequence, ci gopacket.CaptureInfo) {
				appendSpan(lo, hi, seq, tcpOriginalFromCapture(ci))
			}) {
			return begin
		}
	}
	reassembly.ForEachSequenceRange(sg, func(lo, hi int, seq reassembly.Sequence) {
		appendSpan(lo, hi, seq, nil)
	})
	return begin
}

func (s *bufferedSIPStream) releaseRange(begin, end int64) {
	root := s.connection()
	root.retainedMu.Lock()
	s.releaseRangeLocked(begin, end)
	root.retainedMu.Unlock()
}

func (s *bufferedSIPStream) releaseRangeLocked(begin, end int64) {
	if begin >= end {
		return
	}
	original := s.retained
	kept := original[:0]
	// A middle deletion can split one extent. Preserve the unvisited metadata
	// in that exceptional case; payload remains borrowed from the same chunk.
	for _, span := range original {
		if span.begin < begin && span.end > end {
			claim, err := s.factory.retentionOwner().TryReserve(0, uint64(len(original)+1)*uint64(unsafe.Sizeof(sipRetainedRange{})))
			if err != nil {
				root := s.connection()
				root.fenceIntegrity()
				return
			}
			oldClaim := s.retainedMetadata
			defer oldClaim.Release()
			s.retainedMetadata = claim
			kept = make([]sipRetainedRange, 0, len(original)+1)
			break
		}
	}
	for _, span := range original {
		if span.end <= begin || span.begin >= end {
			kept = append(kept, span)
			continue
		}
		if span.begin < begin {
			n := int(begin - span.begin)
			left := span
			left.end, left.data = begin, span.data[:n]
			kept = append(kept, left)
		}
		if span.end > end {
			n := int(end - span.begin)
			right := span
			right.begin, right.sequence, right.data = end, span.sequence.Add(n), span.data[n:]
			kept = append(kept, right)
		}
		if span.begin < begin && span.end > end {
			span.original.hold(1)
			if span.owner != nil {
				span.owner.spans++
			}
		} else if span.begin >= begin && span.end <= end {
			releaseSIPSpan(span)
		}
	}
	if len(kept) <= len(original) {
		clear(original[len(kept):])
	}
	if len(kept) == 0 {
		s.retained = nil
		s.retainedMetadata.Release()
		s.retainedMetadata = nil
	} else {
		s.retained = kept
	}
}

func (s *bufferedSIPStream) releaseThrough(end int64) { s.releaseRange(0, end) }

func (s *bufferedSIPStream) CompareRetainedOverlap(dir reassembly.TCPFlowDirection, sequence reassembly.Sequence, incoming []byte) int {
	root := s.connection()
	root.retainedMu.Lock()
	defer root.retainedMu.Unlock()
	half := root.half(dir)
	differing := 0
	for _, span := range half.retained {
		offset := sequence.Difference(span.sequence)
		lo, hi := max(0, offset), min(len(incoming), offset+len(span.data))
		for i := lo; i < hi; i++ {
			if incoming[i] != span.data[i-offset] {
				differing++
			}
		}
	}
	if differing != 0 {
		root.fenceIntegrity()
	}
	return differing
}

// A worker cursor counts original wire bytes, independently of normalized SIP
// strings and bufio read-ahead. Replay rewinds only the consumed logical cursor.
type sipParserOwnership struct {
	reader       *streamChunkReader
	cursor       int64
	messageBegin int64
	initialized  bool
	messageKnown bool
}

func (o *sipParserOwnership) consume(n int) {
	if o == nil {
		return
	}
	if !o.initialized {
		o.cursor = o.reader.firstBegin
		o.initialized = true
	}
	o.cursor += int64(n)
}
func (o *sipParserOwnership) discard() {
	if o != nil && o.initialized {
		o.reader.stream.releaseThrough(o.cursor)
	}
}
func (o *sipParserOwnership) boundary() {
	if o == nil {
		return
	}
	o.cursor = o.reader.nextOffset()
	o.initialized = true
	o.discard()
}
func (o *sipParserOwnership) admit(withOriginals bool) (bool, *TCPContributors, error) {
	if o == nil {
		return true, nil, nil
	}
	s := o.reader.stream
	root := s.connection()
	root.retainedMu.Lock()
	defer root.retainedMu.Unlock()
	if !s.beginMessageHandoff() {
		return false, nil, nil
	}
	var originals *TCPContributors
	if withOriginals && o.messageKnown {
		var err error
		originals, err = s.retainExactTCPOriginalsLocked(o.messageBegin, o.cursor)
		if err != nil {
			s.endMessageHandoff()
			return false, nil, err
		}
	}
	s.releaseRangeLocked(0, o.cursor)
	return true, originals, nil
}

func readOwnedSIPLine(reader *bufio.Reader, limit int, ownership *sipParserOwnership) (string, error) {
	line, err := readBoundedLine(reader, limit)
	ownership.consume(len(line))
	return line, err
}

func (s *bufferedSIPStream) drainRetainedQueue(queue <-chan streamChunk) {
	s.discardRetainedQueue(queue, true)
}

// A conflict can discard queued markers while an already-admitted callback is
// still running. Release their queue custody without reporting a successful
// barrier: its caller must join workerDone before confirming that handoff.
func (s *bufferedSIPStream) discardRetainedQueue(queue <-chan streamChunk, completeBarriers bool) {
	for {
		select {
		case chunk, ok := <-queue:
			if !ok {
				return
			}
			if chunk.barrier != nil {
				if completeBarriers {
					chunk.barrier.complete(nil)
				}
				chunk.barrier.releaseQueue()
				continue
			}
			s.releaseRange(chunk.begin, chunk.begin+int64(len(chunk.data)))
			chunk.retention.Release()
		default:
			return
		}
	}
}

// Rearm's existing bounded probe may move bytes into a concatenated buffer.
// Point comparison ownership at that live buffer rather than preserving copies
// of the former chunk allocations.
func (s *bufferedSIPStream) rebindRetained(begin int64, data []byte) {
	root := s.connection()
	root.retainedMu.Lock()
	defer root.retainedMu.Unlock()
	end := begin + int64(len(data))
	for i := range s.retained {
		span := &s.retained[i]
		if span.begin >= begin && span.end <= end {
			span.data = data[span.begin-begin : span.end-begin]
		}
	}
}

func (s *bufferedSIPStream) rebindRetainedStorage(begin int64, data []byte, claim *sipretention.Lease) bool {
	if claim == nil {
		s.rebindRetained(begin, data)
		return true
	}
	lease, err := claim.Retain()
	if err != nil {
		return false
	}
	owner := &sipChunkOwnership{lease: lease}
	root := s.connection()
	root.retainedMu.Lock()
	defer root.retainedMu.Unlock()
	end := begin + int64(len(data))
	for i := range s.retained {
		span := &s.retained[i]
		if span.begin >= begin && span.end <= end {
			releaseSIPChunkSpan(span.owner)
			span.owner = owner
			owner.spans++
			span.data = data[span.begin-begin : span.end-begin]
		}
	}
	if owner.spans == 0 {
		lease.Release()
	}
	return true
}

func (s *bufferedSIPStream) clearRearmRetention() {
	s.rearmRetention.Release()
	s.rearmRetention = nil
}
