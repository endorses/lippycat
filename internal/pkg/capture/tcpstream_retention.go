package capture

import (
	"math"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
)

// Reader-local refusal is not a native assembler callback. Publish it once to
// the owning protocol before interruption can retire its final worker. External
// native discontinuities keep their existing observer/counter path.
func (c *TCPStreamConnection) failReader(reason string, discontinuity reassembly.DiscontinuityReason) {
	c.mu.Lock()
	var notify func(string)
	if !c.readerFailureReported {
		c.readerFailureReported = true
		notify = c.readerFailure
	}
	c.mu.Unlock()
	if notify != nil {
		notify(reason)
	}
	c.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: discontinuity})
}

func (s *tcpReaderStorage) shrinkLocked(n int) {
	if s != nil && s.quota != nil && n != 0 && !s.quota.Shrink(n) {
		logger.Error("TCP reader storage release invariant failed", "bytes", n)
	}
}

func (s *tcpReaderStorage) retireLocked() {
	if s != nil && s.quota != nil && s.closed && s.pumpDone && s.chunks == 0 && s.rangeBytes == 0 {
		s.quota.Release()
		s.quota = nil
	}
}

func (c *TCPStreamConnection) releaseChunkLocked(chunk *tcpReaderChunk) {
	if chunk == nil {
		return
	}
	chunk.refs--
	if chunk.refs != 0 {
		return
	}
	if storage := chunk.storage; storage != nil {
		storage.shrinkLocked(len(chunk.data) + int(unsafe.Sizeof(tcpReaderChunk{})))
		storage.chunks--
		storage.retireLocked()
	}
	chunk.data = nil
}

func (s *TCPHalfStream) releaseChunk(chunk *tcpReaderChunk) {
	if chunk != nil {
		s.connection.mu.Lock()
		s.connection.releaseChunkLocked(chunk)
		s.connection.mu.Unlock()
	}
}

func (c *TCPStreamConnection) clearRangesLocked(i int) {
	for j := range c.retained[i] {
		span := &c.retained[i][j]
		span.data = nil
		c.releaseChunkLocked(span.chunk)
		*span = tcpReaderRange{}
	}
	c.retained[i] = nil
	if half := c.halves[i]; half != nil && half.storage != nil {
		storage := half.storage
		storage.shrinkLocked(storage.rangeBytes)
		storage.rangeBytes = 0
		storage.retireLocked()
	}
}

func (c *TCPStreamConnection) reserveRangesLocked(i, capacity int) ([]tcpReaderRange, bool) {
	const size = int(unsafe.Sizeof(tcpReaderRange{}))
	if capacity < 0 || capacity > math.MaxInt/size {
		return nil, false
	}
	if storage := c.halves[i].storage; storage != nil {
		if storage.quota == nil || !storage.quota.Grow(capacity*size) {
			return nil, false
		}
	}
	return make([]tcpReaderRange, 0, capacity), true
}

func (c *TCPStreamConnection) replaceRangesLocked(i int, ranges []tcpReaderRange) {
	if storage := c.halves[i].storage; storage != nil {
		storage.shrinkLocked(storage.rangeBytes)
		storage.rangeBytes = cap(ranges) * int(unsafe.Sizeof(tcpReaderRange{}))
	}
	c.retained[i] = ranges
}

func (c *TCPStreamConnection) growRangesLocked(i, extra int) bool {
	old := c.retained[i]
	if extra < 0 || extra > math.MaxInt-len(old) {
		return false
	}
	needed := len(old) + extra
	if needed <= cap(old) {
		return true
	}
	capacity := needed
	if cap(old) <= math.MaxInt/2 {
		capacity = max(capacity, cap(old)*2)
	}
	next, ok := c.reserveRangesLocked(i, capacity)
	if !ok {
		return false
	}
	next = append(next, old...)
	clear(old)
	c.replaceRangesLocked(i, next)
	return true
}
