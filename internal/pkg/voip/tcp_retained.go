package voip

import (
	"bufio"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
)

// sipRetainedRange borrows the original owned SG copy. It follows bytes through
// the queue, reader and parser until discard or semantic admission; it is not a
// retransmission history.
type sipRetainedRange struct {
	begin, end int64
	sequence   reassembly.Sequence
	data       []byte
}

func (s *bufferedSIPStream) retainChunk(sg reassembly.ScatterGather, data []byte) int64 {
	root := s.connection()
	root.retainedMu.Lock()
	defer root.retainedMu.Unlock()
	begin := s.retainedNext
	s.retainedNext += int64(len(data))
	reassembly.ForEachSequenceRange(sg, func(lo, hi int, seq reassembly.Sequence) {
		s.retained = append(s.retained, sipRetainedRange{begin + int64(lo), begin + int64(hi), seq, data[lo:hi]})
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
			kept = append(kept, sipRetainedRange{span.begin, begin, span.sequence, span.data[:n]})
		}
		if span.end > end {
			n := int(end - span.begin)
			kept = append(kept, sipRetainedRange{end, span.end, span.sequence.Add(n), span.data[n:]})
		}
	}
	if len(kept) <= len(original) {
		clear(original[len(kept):])
	}
	if len(kept) == 0 {
		s.retained = nil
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
	reader      *streamChunkReader
	cursor      int64
	initialized bool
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
func (o *sipParserOwnership) admit() bool {
	if o == nil {
		return true
	}
	s := o.reader.stream
	root := s.connection()
	root.retainedMu.Lock()
	defer root.retainedMu.Unlock()
	if !s.beginMessageHandoff() {
		return false
	}
	s.releaseRangeLocked(0, o.cursor)
	return true
}

func readOwnedSIPLine(reader *bufio.Reader, limit int, ownership *sipParserOwnership) (string, error) {
	line, err := readBoundedLine(reader, limit)
	ownership.consume(len(line))
	return line, err
}

func (s *bufferedSIPStream) drainRetainedQueue(queue <-chan streamChunk) {
	for {
		select {
		case chunk, ok := <-queue:
			if !ok {
				return
			}
			s.releaseRange(chunk.begin, chunk.begin+int64(len(chunk.data)))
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
