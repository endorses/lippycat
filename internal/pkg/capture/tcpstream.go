package capture

import (
	"errors"
	"io"
	"sync"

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
	mu       sync.Mutex
	dataChan chan []byte
	writer   *io.PipeWriter
	closed   bool
	failed   bool
	done     chan struct{}
}

// NewTCPHalfStream creates an owned bounded queue and reader. Callers must close
// the reader when finished. Integrity failure interrupts even a blocked write;
// only normal completion drains queued bytes and delivers ordinary EOF.
func NewTCPHalfStream() (*TCPHalfStream, *TCPStreamReader) {
	pr, pw := io.Pipe()
	s := &TCPHalfStream{dataChan: make(chan []byte, tcpHalfStreamBufferChunks), writer: pw, done: make(chan struct{})}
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
	reader *io.PipeReader
	stream *TCPHalfStream
}

func (r *TCPStreamReader) Read(p []byte) (int, error) { return r.reader.Read(p) }
func (r *TCPStreamReader) Close() error               { return r.CloseWithError(nil) }
func (r *TCPStreamReader) CloseWithError(err error) error {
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
