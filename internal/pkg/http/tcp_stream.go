//go:build cli || all

package http

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strconv"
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
	pipeReader *io.PipeReader
	pipeWriter *io.PipeWriter
	bufReader  *bufio.Reader
	ctx        context.Context
	cancel     context.CancelFunc
	copyDone   chan struct{}
	closeOnce  sync.Once
}

func newSafeHTTPReader(reader io.Reader, ctx context.Context) *safeHTTPReader {
	pipeReader, pipeWriter := io.Pipe()
	ctx, cancel := context.WithCancel(ctx)

	sr := &safeHTTPReader{
		pipeReader: pipeReader,
		pipeWriter: pipeWriter,
		bufReader:  bufio.NewReader(pipeReader),
		ctx:        ctx,
		cancel:     cancel,
		copyDone:   make(chan struct{}),
	}

	// Start copy goroutine
	go func() {
		defer close(sr.copyDone)
		defer pipeWriter.Close()

		if reader == nil {
			pipeWriter.CloseWithError(io.ErrClosedPipe)
			return
		}

		buf := make([]byte, 4096)
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			n, err := reader.Read(buf)
			if n > 0 {
				if _, writeErr := pipeWriter.Write(buf[:n]); writeErr != nil {
					return
				}
			}
			if err != nil {
				if err != io.EOF {
					pipeWriter.CloseWithError(err)
				}
				return
			}
		}
	}()

	return sr
}

func (sr *safeHTTPReader) ReadLine() (string, error) {
	if sr.ctx.Err() != nil {
		return "", sr.ctx.Err()
	}
	return sr.bufReader.ReadString('\n')
}

func (sr *safeHTTPReader) Read(p []byte) (int, error) {
	if sr.ctx.Err() != nil {
		return 0, sr.ctx.Err()
	}
	return sr.bufReader.Read(p)
}

func (sr *safeHTTPReader) close() {
	sr.closeOnce.Do(func() {
		sr.cancel()
		sr.pipeReader.Close()
	})
}

func (s *HTTPStream) run() {
	logger.Debug("HTTP stream starting",
		"flow", s.flow.String(),
		"is_from_server", s.isFromServer)

	s.safeReader = newSafeHTTPReader(s.reader, s.ctx)

	defer func() {
		s.safeReader.close()
		// Close the reassembly reader so the adapter's pump goroutine unblocks.
		_ = s.reader.Close()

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

		// Read request/response line
		line, err := s.safeReader.ReadLine()
		if err != nil {
			if err != io.EOF && s.ctx.Err() == nil {
				logger.Debug("HTTP stream read error", "error", err)
			}
			return
		}

		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}

		// Parse as request or response
		metadata := &types.HTTPMetadata{
			SessionID: s.sessionID,
			Headers:   make(map[string]string),
		}

		if s.parser.ParseLine(line, metadata, s.isFromServer) {
			// Read headers
			if err := s.readHeaders(metadata); err != nil {
				return
			}

			// Check for body
			if s.shouldReadBody(metadata) {
				if err := s.readBody(metadata); err != nil {
					return
				}
			}

			// Notify handler
			if s.factory != nil && s.factory.handler != nil {
				s.factory.handler.HandleHTTPMessage(metadata, s.sessionID, s.flow)
			}
		}
	}
}

// readHeaders reads HTTP headers until empty line.
func (s *HTTPStream) readHeaders(metadata *types.HTTPMetadata) error {
	for i := 0; i < 100; i++ {
		line, err := s.safeReader.ReadLine()
		if err != nil {
			return err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			return nil
		}
		s.parser.ParseLine(line, metadata, s.isFromServer)
	}
	return fmt.Errorf("HTTP header count exceeded")
}

// shouldReadBody determines if we should read the body.
func (s *HTTPStream) shouldReadBody(metadata *types.HTTPMetadata) bool {
	// Only read body for responses with content
	if metadata.Type == "response" {
		// No body for 1xx, 204, 304
		if metadata.StatusCode < 200 || metadata.StatusCode == 204 || metadata.StatusCode == 304 {
			return false
		}
	}

	// Check Content-Length or Transfer-Encoding
	if metadata.ContentLength > 0 {
		return true
	}

	if te, ok := metadata.Headers["transfer-encoding"]; ok {
		if strings.Contains(strings.ToLower(te), "chunked") {
			return true
		}
	}

	_, hasLength := metadata.Headers["content-length"]
	return metadata.Type == "response" && !hasLength
}

// readBody reads the HTTP body.
func (s *HTTPStream) readBody(metadata *types.HTTPMetadata) error {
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
	if te, ok := metadata.Headers["transfer-encoding"]; ok && strings.Contains(strings.ToLower(te), "chunked") {
		err = s.readChunkedBody(&body, &total, maxBodySize)
	} else if metadata.ContentLength > 0 {
		err = s.readFixedBody(&body, &total, maxBodySize, metadata.ContentLength)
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
		line, err := s.safeReader.ReadLine()
		if err != nil {
			return err
		}
		sizeText, _, _ := strings.Cut(strings.TrimSpace(line), ";")
		size, err := strconv.ParseInt(sizeText, 16, 64)
		if err != nil || size < 0 {
			return fmt.Errorf("invalid HTTP chunk length")
		}
		if size == 0 {
			// Trailers terminate only at their empty line, never at an error.
			for i := 0; i < 100; i++ {
				line, err := s.safeReader.ReadLine()
				if err != nil {
					return err
				}
				if line == "\r\n" || line == "\n" {
					return nil
				}
			}
			return fmt.Errorf("HTTP trailer count exceeded")
		}
		if err := s.readFixedBody(body, total, maxSize, size); err != nil {
			return err
		}
		line, err = s.safeReader.ReadLine()
		if err != nil {
			return err
		}
		if line != "\r\n" && line != "\n" {
			return fmt.Errorf("invalid HTTP chunk delimiter")
		}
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
	return &HTTPStream{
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
