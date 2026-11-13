//go:build cli || hunter || tap || all

package http

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"math"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
)

// HTTPStream represents a TCP stream that processes HTTP protocol.
type HTTPStream struct {
	reader       io.ReadCloser
	safeReader   *safeHTTPReader
	ctx          context.Context
	factory      *httpStreamFactory
	flow         gopacket.Flow
	reverseFlow  gopacket.Flow
	createdAt    time.Time
	isFromServer bool
	sessionID    string
	parser       *Parser
	ownership    *capture.TCPStreamReader
	headerBytes  int
	native       *nativeHTTPConnection
	direction    reassembly.TCPFlowDirection
	control      *Control // capture-ordered shared framing decisions for native streams

	// Body capture state
	bodyBuffer     strings.Builder     // Accumulated body content
	bodySize       int                 // Total body size seen
	bodyTruncated  bool                // Body exceeded max size
	inBodyMode     bool                // True when past headers
	contentLength  int64               // Expected body size (from Content-Length)
	chunkedMode    bool                // True if Transfer-Encoding: chunked
	headerMetadata *types.HTTPMetadata // Metadata from headers
}

// safeHTTPReader wraps a reassembled byte stream to provide interruptible reads.
type safeHTTPReader struct {
	pipeReader    *io.PipeReader
	pipeWriter    *io.PipeWriter
	bufReader     *bufio.Reader
	ctx           context.Context
	cancel        context.CancelFunc
	source        io.Reader
	copyDone      chan struct{}
	watchDone     chan struct{}
	interruptOnce sync.Once
	closeOnce     sync.Once
	consumed      int64
}

func logHTTPPipeClose(operation string, err error) {
	if err != nil {
		logger.Error("Failed to close HTTP stream pipe", "operation", operation, "error", err)
	}
}

func newSafeHTTPReader(reader io.Reader, ctx context.Context) *safeHTTPReader {
	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(ctx)
	sr := &safeHTTPReader{pipeReader: pr, pipeWriter: pw, bufReader: bufio.NewReader(pr), ctx: ctx, cancel: cancel, source: reader, copyDone: make(chan struct{}), watchDone: make(chan struct{})}
	go func() {
		defer close(sr.copyDone)
		defer func() { logHTTPPipeClose("close_copy_writer", pw.Close()) }()
		if reader == nil {
			logHTTPPipeClose("nil_source", pw.CloseWithError(io.ErrClosedPipe))
			return
		}
		buf := make([]byte, 4096)
		for {
			if ctx.Err() != nil {
				return
			}
			n, err := reader.Read(buf)
			if n > 0 {
				if _, writeErr := pw.Write(buf[:n]); writeErr != nil {
					return
				}
			}
			if err != nil {
				if err != io.EOF {
					logHTTPPipeClose("copy_source_error", pw.CloseWithError(err))
				}
				return
			}
		}
	}()
	go func() {
		defer close(sr.watchDone)
		select {
		case <-ctx.Done():
			sr.interrupt()
		case <-sr.copyDone:
		}
	}()
	return sr
}

func (sr *safeHTTPReader) interrupt() {
	sr.interruptOnce.Do(func() {
		logHTTPPipeClose("interrupt_reader", sr.pipeReader.CloseWithError(sr.ctx.Err()))
		logHTTPPipeClose("interrupt_writer", sr.pipeWriter.CloseWithError(sr.ctx.Err()))
		// Production sources own an interruptible pipe. Finite readers used by
		// parser helpers finish naturally after their downstream write is closed.
		if closer, ok := sr.source.(io.Closer); ok {
			logHTTPPipeClose("close_source", closer.Close())
		}
	})
}

func (sr *safeHTTPReader) consume(n int) error {
	if int64(n) > math.MaxInt64-sr.consumed {
		return fmt.Errorf("HTTP consumed offset exceeds representable range")
	}
	sr.consumed += int64(n)
	return nil
}

func (sr *safeHTTPReader) ReadLine() (string, error) {
	return sr.readLineLimit(DefaultMaxHTTPHeaderBytes)
}

func (sr *safeHTTPReader) readLineLimit(limit int) (string, error) {
	if sr.ctx.Err() != nil {
		return "", sr.ctx.Err()
	}
	if limit <= 0 {
		return "", fmt.Errorf("HTTP header byte limit exceeded")
	}
	var line strings.Builder
	for {
		fragment, err := sr.bufReader.ReadSlice('\n')
		if consumeErr := sr.consume(len(fragment)); consumeErr != nil {
			return "", consumeErr
		}
		if len(fragment) > limit-line.Len() {
			return "", fmt.Errorf("HTTP header byte limit exceeded")
		}
		line.Write(fragment)
		if err == bufio.ErrBufferFull {
			continue
		}
		return line.String(), err
	}
}

func (sr *safeHTTPReader) Read(p []byte) (int, error) {
	if sr.ctx.Err() != nil {
		return 0, sr.ctx.Err()
	}
	n, err := sr.bufReader.Read(p)
	if consumeErr := sr.consume(n); consumeErr != nil {
		return n, consumeErr
	}
	return n, err
}

func (sr *safeHTTPReader) close() {
	sr.closeOnce.Do(func() {
		sr.cancel()
		sr.interrupt()
		<-sr.copyDone
		<-sr.watchDone
		sr.bufReader = nil
	})
}

func (s *HTTPStream) headerLimit() int {
	if s.factory != nil && s.factory.maxHeaderBytes > 0 {
		return s.factory.maxHeaderBytes
	}
	return DefaultMaxHTTPHeaderBytes
}
func (s *HTTPStream) readHeaderLine() (string, error) {
	line, err := s.safeReader.readLineLimit(s.headerLimit() - s.headerBytes)
	s.headerBytes += len(line)
	return line, err
}
func (s *HTTPStream) releaseRange(begin, end int64) {
	if s.ownership != nil {
		s.ownership.ReleaseRange(begin, end)
	}
}
func (s *HTTPStream) discardThrough() {
	if s.ownership != nil {
		s.ownership.CommitThrough(s.safeReader.consumed)
	}
}

func (s *HTTPStream) run() {
	logger.Debug("HTTP stream starting",
		"flow", s.flow.String(),
		"is_from_server", s.isFromServer)

	s.safeReader = newSafeHTTPReader(s.reader, s.ctx)

	defer func() {
		if s.ctx.Err() != nil {
			if s.control != nil {
				s.control.Fail()
			}
			if s.native != nil && s.native.observer != nil {
				s.native.observer.FailHTTPStream()
			}
		}
		s.safeReader.close()
		// Close the reassembly reader so the adapter's pump goroutine unblocks.
		logHTTPPipeClose("close_stream_reader", s.reader.Close())

		if s.factory != nil {
			atomic.AddInt64(&s.factory.activeGoroutines, -1)
		}

		logger.Debug("HTTP stream completed",
			"flow", s.flow.String(),
			"duration", time.Since(s.createdAt))
	}()

	// Process HTTP messages
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
		}

		if s.control != nil && !s.control.WaitReadable(s.ctx, s.isFromServer, s.safeReader.consumed) {
			return
		}
		headerBegin := s.safeReader.consumed
		head, err := s.readHead()
		if err != nil {
			if err != io.EOF || s.headerBytes != 0 {
				s.stopControl(headerBegin)
			}
			if err != io.EOF && s.ctx.Err() == nil {
				logger.Debug("HTTP stream framing stopped", "error", err)
			}
			return
		}
		metadata := head.Metadata
		if metadata.IsServer != s.isFromServer {
			s.failControl()
			return
		}
		metadata.SessionID = s.sessionID
		headerEnd := s.safeReader.consumed
		var plan BodyPlan
		if s.control != nil {
			decision, available := s.control.Decision(s.isFromServer, headerEnd)
			if !available {
				s.failControl()
				return
			}
			plan = decision.Plan
			if s.factory == nil || !s.factory.disableRequestMetadata {
				decision.ApplyMetadata(metadata)
			}
		} else {
			plan = head.Plan("")
		}
		if plan.Kind != BodyNone && plan.Kind != BodyTunnel && !(plan.Kind == BodyFixed && plan.Length == 0) {
			if err := s.readBodyPlan(metadata, plan); err != nil {
				s.stopControl(headerBegin)
				return
			}
		}
		// The gate and release are one transaction with overlap comparison.
		admit := func() bool { return s.ownership == nil || s.ownership.BeginHandoff(s.safeReader.consumed) }
		admitted := false
		if s.control != nil {
			admitted = s.control.Admit(s.isFromServer, headerEnd, admit)
		} else {
			admitted = admit()
		}
		if !admitted {
			s.stopControl(headerBegin)
			return
		}
		if s.native != nil && s.native.observer != nil {
			s.native.observer.CompleteHTTPMessage(s.direction, headerBegin, s.safeReader.consumed, metadata)
		}
		if s.factory != nil && s.factory.handler != nil {
			s.factory.handler.HandleHTTPMessage(metadata, s.sessionID, s.flow)
		}
		if s.ownership != nil {
			s.ownership.EndHandoff()
		}
		if s.native != nil {
			if observer, ok := s.native.observer.(HTTPMessageReleaseObserver); ok {
				observer.ReleaseHTTPMessage(s.direction, s.safeReader.consumed)
			}
		}
		if s.control != nil {
			s.control.Complete(s.isFromServer, headerEnd)
		}
		if plan.Kind == BodyTunnel {
			return
		}
	}
}

func (s *HTTPStream) stopControl(begin int64) {
	if s.native != nil && s.native.observer != nil {
		s.native.observer.StopHTTPDirection(s.direction, begin)
	}
	if s.control != nil {
		s.control.StopDirection(s.isFromServer, begin)
	}
}

// failControl prevents a worker-side parsing failure from leaving request
// authority alive for a delayed opposite worker.
func (s *HTTPStream) failControl() {
	if s.control == nil || s.control.DirectionStopped(s.isFromServer) {
		return
	}
	// Captured malformed framing is already stopped directionally. A parser
	// disagreement with otherwise valid captured authority is an integrity fault.
	s.control.Fail()
	if s.native != nil && s.native.observer != nil {
		s.native.observer.FailHTTPStream()
	}
	if s.ownership != nil {
		s.ownership.FailInterpretation()
	}
}

// readHead retains bounded raw header evidence until the complete section has
// passed shared validation. A malformed start/header never triggers rescan.
func (s *HTTPStream) readHead() (*Head, error) {
	s.headerBytes = 0
	var raw bytes.Buffer
	for lines := 0; lines < 102; lines++ {
		line, err := s.readHeaderLine()
		if err != nil {
			return nil, err
		}
		if !strings.HasSuffix(line, "\r\n") {
			return nil, fmt.Errorf("invalid HTTP line ending")
		}
		raw.WriteString(line)
		if line == "\r\n" {
			head, complete, err := ParseHead(raw.Bytes(), s.headerLimit())
			if err != nil {
				return nil, err
			}
			if !complete {
				return nil, fmt.Errorf("incomplete HTTP header section")
			}
			return head, nil
		}
	}
	return nil, fmt.Errorf("HTTP header count exceeded")
}

func metadataBodyPlan(metadata *types.HTTPMetadata) BodyPlan {
	_, hasLength := metadata.Headers["content-length"]
	return (&Head{Metadata: metadata, HasContentLength: hasLength, Chunked: strings.EqualFold(metadata.Headers["transfer-encoding"], "chunked")}).Plan("")
}

// shouldReadBody determines if we should read the body.
func (s *HTTPStream) shouldReadBody(metadata *types.HTTPMetadata) bool {
	plan := metadataBodyPlan(metadata)
	return plan.Kind != BodyNone && plan.Kind != BodyTunnel && !(plan.Kind == BodyFixed && plan.Length == 0)
}

// readBody reads the HTTP body.
func (s *HTTPStream) readBody(metadata *types.HTTPMetadata) error {
	return s.readBodyPlan(metadata, metadataBodyPlan(metadata))
}

func (s *HTTPStream) readBodyPlan(metadata *types.HTTPMetadata, plan BodyPlan) error {
	// Framing is mandatory even when previews are disabled. A zero preview
	// bound discards body bytes incrementally instead of retaining them.
	captureBody := s.factory != nil && s.factory.captureBody
	maxBodySize := 0
	if captureBody {
		maxBodySize = 64 * 1024
		if s.factory.maxBodySize > 0 {
			maxBodySize = s.factory.maxBodySize
		}
	}
	var body strings.Builder
	var total int
	var err error
	if plan.Kind == BodyNone || plan.Kind == BodyTunnel {
		return nil
	}
	if plan.Kind == BodyChunked {
		err = s.readChunkedBody(&body, &total, maxBodySize)
	} else if plan.Kind == BodyFixed {
		err = s.readFixedBody(&body, &total, maxBodySize, plan.Length)
	} else {
		// Only ordinary EOF completes a close-delimited response. A pipe
		// integrity error must never be interpreted as the closing delimiter.
		buf := make([]byte, 4096)
		for {
			n, readErr := s.safeReader.Read(buf)
			if appendErr := s.appendBody(&body, &total, maxBodySize, buf[:n]); appendErr != nil {
				err = appendErr
				break
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				err = readErr
				break
			}
		}
	}
	if err != nil {
		return err
	}
	metadata.BodyPreview = body.String()
	metadata.BodySize = total
	metadata.BodyTruncated = captureBody && total > maxBodySize
	return nil
}

func (s *HTTPStream) appendBody(body *strings.Builder, total *int, maxSize int, data []byte) error {
	// BodySize is an int. Streaming without preview retention must still
	// reject an unrepresentable count before changing the count or preview.
	maxInt := int(^uint(0) >> 1)
	if *total < 0 || len(data) > maxInt-*total {
		return fmt.Errorf("HTTP body size exceeds representable range")
	}
	*total += len(data)
	if s.safeReader != nil {
		keep := min(len(data), max(0, maxSize-body.Len()))
		s.releaseRange(s.safeReader.consumed-int64(len(data))+int64(keep), s.safeReader.consumed)
	}
	if remaining := maxSize - body.Len(); remaining > 0 {
		if len(data) > remaining {
			data = data[:remaining]
		}
		body.Write(data)
	}
	return nil
}

// readFixedBody requires every declared byte; EOF before that is incomplete.
func (s *HTTPStream) readFixedBody(body *strings.Builder, total *int, maxSize int, length int64) error {
	buf := make([]byte, 4096)
	for remaining := length; remaining > 0; {
		toRead := len(buf)
		if remaining < int64(toRead) {
			toRead = int(remaining)
		}
		n, err := s.safeReader.Read(buf[:toRead])
		if appendErr := s.appendBody(body, total, maxSize, buf[:n]); appendErr != nil {
			return appendErr
		}
		remaining -= int64(n)
		if err != nil {
			if err == io.EOF {
				if remaining == 0 {
					return nil
				}
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

func (s *HTTPStream) readChunkedBody(body *strings.Builder, total *int, maxSize int) error {
	for {
		begin := s.safeReader.consumed
		line, err := s.safeReader.readLineLimit(s.headerLimit())
		if err != nil {
			return err
		}
		chunkSize, err := ParseChunkSize([]byte(line))
		if err != nil {
			return err
		}
		size := int64(chunkSize)
		s.releaseRange(begin, s.safeReader.consumed)
		if size == 0 {
			for i := 0; i <= 100; i++ {
				begin = s.safeReader.consumed
				line, err = s.readHeaderLine()
				if err != nil {
					return err
				}
				s.releaseRange(begin, s.safeReader.consumed)
				if err := ValidateTrailer([]byte(line)); err != nil {
					return err
				}
				if line == "\r\n" {
					return nil
				}
			}
			return fmt.Errorf("HTTP trailer count exceeded")
		}
		if err := s.readFixedBody(body, total, maxSize, size); err != nil {
			return err
		}
		begin = s.safeReader.consumed
		line, err = s.safeReader.readLineLimit(2)
		if err != nil {
			return err
		}
		if line != "\r\n" {
			return fmt.Errorf("invalid HTTP chunk delimiter")
		}
		s.releaseRange(begin, s.safeReader.consumed)
	}
}

// createHTTPStream creates a new HTTP stream.
func createHTTPStream(
	reader io.ReadCloser,
	ctx context.Context,
	factory *httpStreamFactory,
	flow gopacket.Flow,
	reverseFlow gopacket.Flow,
	isFromServer bool,
	sessionID string,
) *HTTPStream {
	ownership, _ := reader.(*capture.TCPStreamReader)
	return &HTTPStream{
		ownership:    ownership,
		reader:       reader,
		ctx:          ctx,
		factory:      factory,
		flow:         flow,
		reverseFlow:  reverseFlow,
		isFromServer: isFromServer,
		sessionID:    sessionID,
		createdAt:    time.Now(),
		parser:       NewParser(),
	}
}
