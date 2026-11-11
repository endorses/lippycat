package eventanalysis

import (
	"math"
	"unsafe"
)

// smtpRetentionState owns only exact evidence/range capacities and the retained
// capture-context envelope. SMTP control, parsed fields, preview, MIME and output
// custody remain separate. Dedicated profiles keep their existing behavior.
type smtpRetentionState struct {
	evidenceBytes, rangeBytes, contextBytes uint64
}

func (s *applicationStream) smtpRetentionBudget() *analysisRetentionBudget {
	if s.runtime == nil {
		return nil
	}
	return s.runtime.reassemblyRetention
}

// smtpTransferredRangeCount simulates the existing transfer/coalescing operation
// without allocating its destination. Control gaps in wire sequence space must
// remain gaps even though the retained SMTP evidence itself is contiguous.
func (s *applicationStream) smtpTransferredRangeCount(count int) int {
	length := len(s.smtpRanges)
	var previous applicationSequenceRange
	if length != 0 {
		previous = s.smtpRanges[length-1]
	}
	base := len(s.smtpEvidence)
	for _, span := range s.bufferRanges {
		lo, hi := max(0, span.begin), min(count, span.end)
		if lo >= hi {
			continue
		}
		next := applicationSequenceRange{begin: base + lo, end: base + hi, sequence: span.sequence.Add(lo - span.begin)}
		if length != 0 && previous.end == next.begin && previous.sequence.Add(previous.end-previous.begin) == next.sequence {
			previous.end = next.end
			continue
		}
		length++
		previous = next
	}
	return length
}

func smtpStorageCapacity(current, needed int) int {
	if needed <= current {
		return current
	}
	// Both arrays describe at most the existing 1 MiB transaction envelope;
	// every nonempty range covers at least one byte of retained evidence.
	return max(needed, min(maxReassembledApplicationBytes, max(1, current)*2))
}

func smtpRetainedContextBytes(mark reassemblyMark) (uint64, bool) {
	// mergeCaptureMarks may combine the last semantic context with an earlier
	// CaptureInfo when the last timestamp is unavailable. Account both source
	// referents rather than assuming the ancillary context equals mark.ctx.
	bytes := contextRetentionBytes(mark.ctx)
	if ancillary, ok := captureContext(mark.ci); ok {
		extra := contextRetentionBytes(ancillary)
		if extra > math.MaxUint64-bytes {
			return 0, false
		}
		bytes += extra
	}
	if uint64(unsafe.Sizeof(reassemblyMark{})) > math.MaxUint64-bytes {
		return 0, false
	}
	return bytes + uint64(unsafe.Sizeof(reassemblyMark{})), true
}

// prepareSMTPStorage preflights replacement backing and source-context ownership
// before copying evidence or transferring ranges out of the framing buffer.
// Existing storage remains charged through replacement, and refusal leaves it
// intact for the caller's generation fence. Context capacity is a high-water
// envelope until reset, matching framing mark ownership after consumption.
func (s *applicationStream) prepareSMTPStorage(count int, mark reassemblyMark) bool {
	b := s.smtpRetentionBudget()
	if count < 0 || count > len(s.buffer) {
		return b.reject("buffer")
	}
	if b == nil {
		return true
	}
	if len(s.smtpEvidence) > maxReassembledApplicationBytes || count > maxReassembledApplicationBytes-len(s.smtpEvidence) {
		return b.reject("buffer")
	}
	ranges := s.smtpTransferredRangeCount(count)
	if ranges > maxReassembledApplicationBytes {
		return b.reject("metadata")
	}
	proposed := mark
	if s.smtpContextSet {
		proposed = mergeCaptureMarks(s.smtpContext, mark)
	}
	context, ok := smtpRetainedContextBytes(proposed)
	if !ok {
		return b.reject("metadata")
	}
	context = max(context, s.smtpRetentionState.contextBytes)
	contextGrowth := context - s.smtpRetentionState.contextBytes
	evidenceCapacity := smtpStorageCapacity(cap(s.smtpEvidence), len(s.smtpEvidence)+count)
	rangeCapacity := smtpStorageCapacity(cap(s.smtpRanges), ranges)
	var newEvidence, newRanges uint64
	if evidenceCapacity != cap(s.smtpEvidence) {
		newEvidence = uint64(evidenceCapacity)
	}
	if rangeCapacity != cap(s.smtpRanges) {
		if uint64(rangeCapacity) > math.MaxUint64/uint64(unsafe.Sizeof(applicationSequenceRange{})) {
			return b.reject("metadata")
		}
		newRanges = uint64(rangeCapacity) * uint64(unsafe.Sizeof(applicationSequenceRange{}))
	}
	if contextGrowth > math.MaxUint64-newRanges {
		return b.reject("metadata")
	}
	if !b.reserve(newEvidence, "buffer") {
		return false
	}
	if !b.reserve(newRanges+contextGrowth, "metadata") {
		b.release(newEvidence)
		return false
	}
	if evidenceCapacity != cap(s.smtpEvidence) {
		next := make([]byte, len(s.smtpEvidence), evidenceCapacity)
		copy(next, s.smtpEvidence)
		s.smtpEvidence = next
		b.release(s.smtpRetentionState.evidenceBytes)
		s.smtpRetentionState.evidenceBytes = newEvidence
	}
	if rangeCapacity != cap(s.smtpRanges) {
		next := make([]applicationSequenceRange, len(s.smtpRanges), rangeCapacity)
		copy(next, s.smtpRanges)
		s.smtpRanges = next
		b.release(s.smtpRetentionState.rangeBytes)
		s.smtpRetentionState.rangeBytes = newRanges
	}
	s.smtpRetentionState.contextBytes = context
	return true
}

// releaseSMTPStorage is idempotent and handles each directional owner once.
// Release follows dropping all evidence/range/context referents, including the
// authorizing server half retired by a client transaction reset.
func (s *applicationStream) releaseSMTPStorage() {
	retained := s.smtpRetentionState
	s.smtpEvidence, s.smtpRanges = nil, nil
	s.smtpContext, s.smtpContextSet = reassemblyMark{}, false
	s.smtpRetentionState = smtpRetentionState{}
	s.smtpRetentionBudget().release(retained.evidenceBytes + retained.rangeBytes + retained.contextBytes)
}
