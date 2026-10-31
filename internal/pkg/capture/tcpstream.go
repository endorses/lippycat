package capture

import (
	"errors"
	"io"
	"math"
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// tcpHalfStreamBufferChunks bounds the per-stream reassembled-chunk buffer.
// A full queue terminates interpretation instead of joining bytes across loss.
const tcpHalfStreamBufferChunks = 64

// ErrTCPStreamIntegrity marks an unrecoverable discontinuity in interpreted TCP
// bytes. It intentionally contains no packet contents or connection identifiers.
var ErrTCPStreamIntegrity = errors.New("TCP stream integrity lost")

// TCPHalfStream adapts gopacket's connection-aware reassembly.Stream to a plain
// io.Reader, so protocol parsers (HTTP, SMTP/IMAP/POP3, DNS, TLS) can consume a
// reassembled TCP half-stream without depending on the legacy
// tcpassembly/tcpreader packages (which cannot be linked alongside reassembly —
// both register the same global flags and panic at init).
//
// Reassembled bytes are copied out of the scatter-gather (its pages are reused)
// into a bounded buffered channel, then pumped into an io.Pipe. The consumer
// reads the returned io.Reader and MUST Close it when done (see NewTCPHalfStream)
// so a pump blocked mid-write unblocks and the goroutine exits.
//
// Connection-boundary handling: ReassemblyComplete returns true so a closed
// connection is evicted from the pool; a reused TCP 4-tuple then gets a fresh
// stream instead of appending to the stale one.
type TCPHalfStream struct {
	mu         sync.Mutex
	dataChan   chan []byte
	writer     *io.PipeWriter
	closed     bool
	failed     bool
	stopped    atomic.Bool
	done       chan struct{}
	connection *TCPStreamConnection
	direction  reassembly.TCPFlowDirection
}

// NewTCPHalfStream creates an owned bounded queue and reader. Callers must close
// the reader when finished. Integrity failure interrupts even a blocked write;
// only normal completion drains queued bytes and delivers ordinary EOF.
func NewTCPHalfStream() (*TCPHalfStream, *TCPStreamReader) {
	return newTCPHalfStream(nil, reassembly.TCPDirClientToServer)
}

func newTCPHalfStream(connection *TCPStreamConnection, direction reassembly.TCPFlowDirection) (*TCPHalfStream, *TCPStreamReader) {
	pr, pw := io.Pipe()
	s := &TCPHalfStream{dataChan: make(chan []byte, tcpHalfStreamBufferChunks), writer: pw, done: make(chan struct{}), connection: connection, direction: direction}
	go func() {
		defer close(s.done)
		defer func() {
			if err := pw.Close(); err != nil {
				logger.Error("Failed to close TCP stream pipe", "operation", "close_pipe_writer", "error", err)
			}
		}()
		for b := range s.dataChan {
			s.mu.Lock()
			failed := s.failed
			s.mu.Unlock()
			if failed {
				return
			}
			if _, err := pw.Write(b); err != nil {
				// Reader closure also releases queued allocations without waiting
				// for a future packet or native connection completion.
				s.abort()
				return
			}
		}
	}()
	return s, &TCPStreamReader{reader: pr, stream: s}
}

// TCPStreamReader owns the pipe lifecycle. Keeping the raw pipe private ensures
// consumer closure also terminates an idle pump, without waiting for native TCP
// expiry. NewTCPHalfStream callers consume it through io.Reader/io.ReadCloser.
type TCPStreamReader struct {
	reader    *io.PipeReader
	stream    *TCPHalfStream
	delivered atomic.Int64
}

func (r *TCPStreamReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	for {
		delivered := r.delivered.Load()
		if int64(n) > math.MaxInt64-delivered {
			if c := r.stream.connection; c != nil {
				c.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.QueueOverflow})
			} else {
				r.stream.abort()
			}
			return n, ErrTCPStreamIntegrity
		}
		if r.delivered.CompareAndSwap(delivered, delivered+int64(n)) {
			break
		}
	}
	return n, err
}
func (r *TCPStreamReader) Close() error { return r.CloseWithError(nil) }
func (r *TCPStreamReader) CloseWithError(err error) error {
	r.stream.stopped.Store(true)
	closeErr := r.reader.CloseWithError(err)
	r.stream.abort()
	<-r.stream.done
	return closeErr
}

func (s *TCPHalfStream) abortLocked() {
	if s.failed {
		return
	}
	s.failed = true
	s.stopped.Store(true)
	if s.connection != nil {
		s.connection.clearHalf(s.direction)
	}
	// PipeWriter.CloseWithError is nonblocking and unblocks any active write.
	if err := s.writer.CloseWithError(ErrTCPStreamIntegrity); err != nil {
		logger.Error("Failed to abort TCP stream pipe", "operation", "abort_pipe_writer", "error", err)
	}
	if !s.closed {
		s.closed = true
		close(s.dataChan)
	}
	for range s.dataChan {
	} // release queued bytes; sends hold mu too
}

func (s *TCPHalfStream) abort() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.abortLocked()
}

// ReassemblyDiscontinuity fences this native connection's interpretation.
func (s *TCPHalfStream) ReassemblyDiscontinuity(reassembly.Discontinuity) {
	s.abort()
}

// Accept implements reassembly.Stream. Accept healthy packets and force reassembly
// to start from the first packet seen for the connection (even mid-stream with
// no observed SYN) — passive-monitor behaviour. start has effect only on a fresh
// connection; it is ignored once a start sequence is established.
func (s *TCPHalfStream) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, dir reassembly.TCPFlowDirection, nextSeq reassembly.Sequence, start *bool, ac reassembly.AssemblerContext) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	*start = true
	return true
}

// ReassembledSG copies bytes while preserving a sticky integrity boundary.
func (s *TCPHalfStream) ReassembledSG(sg reassembly.ScatterGather, ac reassembly.AssemblerContext) {
	if s.connection != nil {
		s.reassembledTracked(sg)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	_, _, _, skip := sg.Info()
	if skip > 0 {
		s.abortLocked()
		return
	}
	available, _ := sg.Lengths()
	if available == 0 {
		return
	}
	data := append([]byte(nil), sg.Fetch(available)...)
	select {
	case s.dataChan <- data:
	default:
		s.abortLocked()
	}
}

// ReassemblyComplete drains a healthy stream; a failed stream remains failed.
func (s *TCPHalfStream) ReassemblyComplete(ac reassembly.AssemblerContext) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		close(s.dataChan)
	}
	return true
}

// TCPStreamConnection separates the two native directions while sharing one
// interpretation fault boundary. A starter must reserve its configured worker
// capacity before calling NewHalf, and return false when admission is refused.
// Refusal of the reverse direction is permanent for this generation and leaves
// an already admitted opposite reader healthy. Starter calls never hold mu.
//
// Tracked bytes borrow the existing SG copy until an explicit parser checkpoint;
// reading or copying into a buffered parser does not release their ownership.
// The registry is not retransmission history and contains no released bytes.
type TCPStreamConnection struct {
	mu        sync.Mutex
	startMu   sync.Mutex
	starter   func(*TCPStreamConnection, reassembly.TCPFlowDirection) bool
	halves    [2]*TCPHalfStream
	attempted [2]bool
	retained  [2][]tcpReaderRange
	next      [2]int64
	failed    bool
	complete  bool
	handoffs  int
}

type tcpReaderRange struct {
	begin, end int64
	sequence   reassembly.Sequence
	data       []byte
}

func tcpDirectionIndex(dir reassembly.TCPFlowDirection) int {
	if dir == reassembly.TCPDirServerToClient {
		return 1
	}
	return 0
}

// NewTCPStreamConnection starts the first-observed direction. Returning nil
// preserves native factory-refusal semantics when its worker cannot be admitted.
func NewTCPStreamConnection(starter func(*TCPStreamConnection, reassembly.TCPFlowDirection) bool) *TCPStreamConnection {
	c := &TCPStreamConnection{starter: starter}
	if !c.ensureHalf(reassembly.TCPDirClientToServer) {
		return nil
	}
	return c
}

// NewHalf creates the reader for a starter's admitted worker. It must only be
// called by the starter. Repeated calls return nil, never a second reader.
func (c *TCPStreamConnection) NewHalf(dir reassembly.TCPFlowDirection) *TCPStreamReader {
	c.mu.Lock()
	defer c.mu.Unlock()
	i := tcpDirectionIndex(dir)
	if c.failed || c.complete || c.halves[i] != nil {
		return nil
	}
	half, reader := newTCPHalfStream(c, dir)
	c.halves[i] = half
	return reader
}

func (c *TCPStreamConnection) ensureHalf(dir reassembly.TCPFlowDirection) bool {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	i := tcpDirectionIndex(dir)
	c.mu.Lock()
	if c.failed || c.complete {
		c.mu.Unlock()
		return false
	}
	if c.attempted[i] {
		ok := c.halves[i] != nil
		c.mu.Unlock()
		return ok
	}
	c.attempted[i] = true
	c.mu.Unlock()
	admitted := c.starter != nil && c.starter(c, dir)
	c.mu.Lock()
	half := c.halves[i]
	if !admitted {
		c.halves[i] = nil
		c.retained[i] = nil
	}
	ok := admitted && half != nil && !c.failed && !c.complete
	c.mu.Unlock()
	if !ok && half != nil {
		half.abort()
	}
	return ok
}

func (c *TCPStreamConnection) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, dir reassembly.TCPFlowDirection, nextSeq reassembly.Sequence, start *bool, ac reassembly.AssemblerContext) bool {
	if !c.ensureHalf(dir) {
		return false
	}
	c.mu.Lock()
	half := c.halves[tcpDirectionIndex(dir)]
	c.mu.Unlock()
	return half.Accept(tcp, ci, dir, nextSeq, start, ac)
}

func (c *TCPStreamConnection) ReassembledSG(sg reassembly.ScatterGather, ac reassembly.AssemblerContext) {
	dir, _, _, _ := sg.Info()
	c.mu.Lock()
	half := c.halves[tcpDirectionIndex(dir)]
	c.mu.Unlock()
	if half != nil {
		half.ReassembledSG(sg, ac)
	}
}

func (c *TCPStreamConnection) markFailedLocked() {
	c.failed = true
	c.retained = [2][]tcpReaderRange{}
}

func (c *TCPStreamConnection) ReassemblyDiscontinuity(reassembly.Discontinuity) {
	c.mu.Lock()
	c.markFailedLocked()
	halves := c.halves
	c.mu.Unlock()
	for _, half := range halves {
		if half != nil {
			half.abort()
		}
	}
}

func (c *TCPStreamConnection) ReassemblyComplete(ac reassembly.AssemblerContext) bool {
	c.mu.Lock()
	c.complete = true
	halves := c.halves
	c.mu.Unlock()
	for _, half := range halves {
		if half != nil {
			half.ReassemblyComplete(ac)
		}
	}
	return true
}

func (c *TCPStreamConnection) clearHalf(dir reassembly.TCPFlowDirection) {
	c.mu.Lock()
	c.retained[tcpDirectionIndex(dir)] = nil
	c.mu.Unlock()
}

func (s *TCPHalfStream) reassembledTracked(sg reassembly.ScatterGather) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	_, _, _, skip := sg.Info()
	c := s.connection
	if skip > 0 {
		c.mu.Lock()
		c.markFailedLocked()
		c.mu.Unlock()
		s.mu.Unlock()
		c.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.SequenceGap})
		return
	}
	available, _ := sg.Lengths()
	if available == 0 {
		s.mu.Unlock()
		return
	}
	data := append([]byte(nil), sg.Fetch(available)...)
	c.mu.Lock()
	if c.failed {
		c.mu.Unlock()
		s.mu.Unlock()
		return
	}
	i := tcpDirectionIndex(s.direction)
	begin := c.next[i]
	if int64(len(data)) > math.MaxInt64-begin {
		c.markFailedLocked()
		c.mu.Unlock()
		s.mu.Unlock()
		c.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.QueueOverflow})
		return
	}
	c.next[i] += int64(len(data))
	reassembly.ForEachSequenceRange(sg, func(lo, hi int, seq reassembly.Sequence) {
		c.retained[i] = append(c.retained[i], tcpReaderRange{begin + int64(lo), begin + int64(hi), seq, data[lo:hi]})
	})
	overflow := false
	select {
	case s.dataChan <- data:
	default:
		c.markFailedLocked()
		overflow = true
	}
	c.mu.Unlock()
	s.mu.Unlock()
	if overflow {
		c.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.QueueOverflow})
	}
}

// CompareRetainedOverlap checks only original wire bytes still owned by the
// corresponding parser direction, including queued, in-flight and read bytes.
// Fault publication shares the same lock as BeginHandoff, so no later semantic
// admission can race ahead of the native discontinuity notification.
func (c *TCPStreamConnection) CompareRetainedOverlap(dir reassembly.TCPFlowDirection, sequence reassembly.Sequence, incoming []byte) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed {
		return 0
	}
	differing := 0
	for _, span := range c.retained[tcpDirectionIndex(dir)] {
		offset := sequence.Difference(span.sequence)
		lo, hi := max(0, offset), min(len(incoming), offset+len(span.data))
		for i := lo; i < hi; i++ {
			if incoming[i] != span.data[i-offset] {
				differing++
			}
		}
	}
	if differing != 0 {
		c.markFailedLocked()
	}
	return differing
}

// FenceRetainedInterpretation lets an external raw owner publish its detected
// conflict under the same admission lock as reader handoffs. It neither closes
// readers nor calls a native observer; the assembler performs discontinuity
// notification after its retained-overlap checker returns.
func (c *TCPStreamConnection) FenceRetainedInterpretation() {
	c.mu.Lock()
	c.markFailedLocked()
	c.mu.Unlock()
}

// DeliveredOffset counts bytes returned by Read. A parser with read-ahead must
// maintain its own consumed cursor; this value is not a parser checkpoint.
func (r *TCPStreamReader) DeliveredOffset() int64 { return r.delivered.Load() }

// ReleaseRange discards a logical byte interval without releasing retained
// headers/previews on either side. Offsets count original bytes, including line
// delimiters. This method is intentionally inert for legacy untracked readers.
func (r *TCPStreamReader) ReleaseRange(begin, end int64) {
	if c := r.stream.connection; c != nil {
		c.mu.Lock()
		c.releaseRangeLocked(tcpDirectionIndex(r.stream.direction), begin, end)
		c.mu.Unlock()
	}
}

func (c *TCPStreamConnection) releaseRangeLocked(i int, begin, end int64) {
	if begin >= end {
		return
	}
	original := c.retained[i]
	kept := original[:0]
	for _, span := range original {
		if span.begin < begin && span.end > end {
			kept = make([]tcpReaderRange, 0, len(original)+1)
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
			kept = append(kept, tcpReaderRange{span.begin, begin, span.sequence, span.data[:n]})
		}
		if span.end > end {
			n := int(end - span.begin)
			kept = append(kept, tcpReaderRange{end, span.end, span.sequence.Add(n), span.data[n:]})
		}
	}
	if len(kept) <= len(original) {
		clear(original[len(kept):])
	}
	if len(kept) == 0 {
		kept = nil
	}
	c.retained[i] = kept
}

// CommitThrough releases discarded parser input through its consumed cursor.
// Use BeginHandoff instead when the release accompanies a semantic publication.
func (r *TCPStreamReader) CommitThrough(end int64) { r.ReleaseRange(0, end) }

// BeginHandoff atomically admits a semantic publication and releases its consumed
// input. Already admitted external handlers may finish after an integrity fault;
// later handoffs are refused. Every successful call requires EndHandoff.
func (r *TCPStreamReader) BeginHandoff(end int64) bool {
	c := r.stream.connection
	if c == nil {
		return !r.stream.stopped.Load()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed || r.stream.stopped.Load() {
		return false
	}
	c.handoffs++
	c.releaseRangeLocked(tcpDirectionIndex(r.stream.direction), 0, end)
	return true
}

func (r *TCPStreamReader) EndHandoff() {
	if c := r.stream.connection; c != nil {
		c.mu.Lock()
		if c.handoffs > 0 {
			c.handoffs--
		}
		c.mu.Unlock()
	}
}

func (r *TCPStreamReader) IntegrityFailed() bool {
	if c := r.stream.connection; c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.failed
	}
	r.stream.mu.Lock()
	defer r.stream.mu.Unlock()
	return r.stream.failed
}

// FailInterpretation fences both directional handoffs and interrupts their
// readers after a consumer detects an unrecoverable parsing failure. The reader
// owns its connection even while the factory is still constructing the stream.
func (r *TCPStreamReader) FailInterpretation() {
	if r.stream.connection != nil {
		r.stream.connection.ReassemblyDiscontinuity(reassembly.Discontinuity{})
		return
	}
	r.stream.abort()
}
