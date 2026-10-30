package email

import (
	"context"
	"io"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/logger"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
)

// SMTPMessageHandler processes SMTP lines after TCP reassembly.
type SMTPMessageHandler interface {
	// HandleSMTPLine is called for each complete SMTP line.
	// Parameters:
	//   - line: complete SMTP line (command or response)
	//   - metadata: parsed SMTP metadata
	//   - sessionID: session identifier for correlation
	//   - flow: network flow identifier
	HandleSMTPLine(line string, metadata *types.EmailMetadata, sessionID string, flow gopacket.Flow)
}

// SMTPStream represents a TCP stream that processes SMTP protocol.
type SMTPStream struct {
	reader       io.ReadCloser
	safeReader   *safeSMTPReader
	ctx          context.Context
	factory      *smtpStreamFactory
	flow         gopacket.Flow
	reverseFlow  gopacket.Flow
	createdAt    time.Time
	isFromServer bool
	sessionID    string
	parser       *Parser

	envelope     types.EmailMetadata
	pendingBytes int
	pending      bool
	inData       bool

	// Body capture state
	bodyBuffer     strings.Builder      // Accumulated body content
	bodySize       int                  // Total body size seen
	bodyTruncated  bool                 // Body exceeded max size
	inBodyMode     bool                 // True when past headers in DATA
	headerMetadata *types.EmailMetadata // Parsed header metadata (before body)
}

// SMTP uses the shared bounded, cancellation-aware mail reader.
type safeSMTPReader = safeMailReader

func newSafeSMTPReader(reader io.Reader, ctx context.Context) *safeSMTPReader {
	return newSafeMailReader(reader, ctx)
}

func (s *SMTPStream) pendingLimit() int {
	if s.factory != nil && s.factory.maxPendingBytes > 0 {
		return s.factory.maxPendingBytes
	}
	return DefaultMaxEmailPendingBytes
}

func (s *SMTPStream) resetTransaction() {
	s.envelope = types.EmailMetadata{}
	s.pendingBytes = 0
	s.pending = false
	s.inData = false
	s.headerMetadata = nil
	s.resetBodyCapture()
}

func (s *SMTPStream) retainLine(bytes int64) bool {
	if bytes < 0 || bytes > int64(s.pendingLimit()-s.pendingBytes) {
		return false
	}
	s.pendingBytes += int(bytes)
	s.pending = true
	return true
}

func (s *SMTPStream) notify(line string, metadata *types.EmailMetadata, release bool) bool {
	return s.safeReader.handoff(s.safeReader.consumed, release, func() {
		if s.factory != nil && s.factory.handler != nil {
			s.factory.handler.HandleSMTPLine(line, metadata, s.sessionID, s.flow)
		}
	})
}

func (s *SMTPStream) run() {
	s.safeReader = newSafeSMTPReader(s.reader, s.ctx)
	defer func() {
		s.safeReader.close()
		s.resetTransaction()
	}()
	for {
		if s.ctx.Err() != nil {
			return
		}
		begin := s.safeReader.consumed
		limit := DefaultMaxEmailPendingBytes
		if s.inData {
			limit = min(limit, s.pendingLimit()-s.pendingBytes)
		}
		raw, err := s.safeReader.readLineLimit(limit)
		if err != nil {
			if err != io.EOF && s.ctx.Err() == nil {
				logger.Debug("SMTP stream read error", "error", err)
			}
			return
		}
		line := strings.TrimRight(raw, "\r\n")
		if s.inData {
			if !s.retainLine(s.safeReader.consumed - begin) {
				return
			}
			if line == "." {
				if !s.processDataContent(nil) {
					return
				}
				s.resetTransaction()
			} else if s.inBodyMode {
				if !s.captureBodyLine(line) {
					return
				}
			} else if line == "" {
				s.inBodyMode = true
			} else {
				s.parser.ParseDataHeader(line, s.headerMetadata)
			}
			continue
		}

		metadata := &types.EmailMetadata{}
		if !s.parser.ParseLine(line, metadata, s.isFromServer) {
			// Unrecognized commands do not authorize the pending envelope.
			s.safeReader.releaseRange(begin, s.safeReader.consumed)
			continue
		}
		retained := false
		if !s.isFromServer {
			switch metadata.Command {
			case "MAIL":
				s.resetTransaction()
				s.safeReader.discardThrough(begin)
				s.envelope.MailFrom = metadata.MailFrom
				retained = true
			case "RCPT":
				s.envelope.RcptTo = append(s.envelope.RcptTo, metadata.RcptTo...)
				retained = true
			case "DATA":
				// Each direction has its own parser. Enter client DATA here;
				// an observed server 354 remains a response diagnostic and cannot
				// place its independent server reader into client content mode.
				s.inData = true
				s.headerMetadata = &types.EmailMetadata{Protocol: "SMTP", Command: "DATA_HEADERS", MailFrom: s.envelope.MailFrom, RcptTo: append([]string(nil), s.envelope.RcptTo...)}
				retained = true
			case "RSET", "QUIT":
				s.resetTransaction()
			}
			metadata.MailFrom = s.envelope.MailFrom
			metadata.RcptTo = append([]string(nil), s.envelope.RcptTo...)
		}
		if retained && !s.retainLine(s.safeReader.consumed-begin) {
			return
		}
		if !s.notify(line, metadata, !s.pending) {
			return
		}
		if s.pending && !retained {
			s.safeReader.releaseRange(begin, s.safeReader.consumed)
		}
	}
}

// captureBodyLine adds a line to the body buffer if body capture is enabled.
func (s *SMTPStream) captureBodyLine(line string) bool {
	maxInt := int(^uint(0) >> 1)
	if s.bodySize < 0 || len(line) >= maxInt-s.bodySize {
		return false
	}
	s.bodySize += len(line) + 1
	if s.factory == nil || !s.factory.captureBody || s.bodyTruncated {
		return true
	}
	maxBodySize := s.factory.maxBodySize
	if maxBodySize <= 0 {
		maxBodySize = 64 * 1024
	}
	text := line
	if s.bodyBuffer.Len() != 0 {
		text = "\n" + text
	}
	remaining := max(0, maxBodySize-s.bodyBuffer.Len())
	if len(text) > remaining {
		text = text[:remaining]
		s.bodyTruncated = true
	}
	s.bodyBuffer.WriteString(text)
	return true
}

// resetBodyCapture resets the body capture state for the next message.
func (s *SMTPStream) resetBodyCapture() {
	s.bodyBuffer.Reset()
	s.bodySize = 0
	s.bodyTruncated = false
	s.inBodyMode = false
}

// processDataHeaders parses header lines but does not emit.
// Headers are stored in headerMetadata for later use by processDataContent.
func (s *SMTPStream) processDataHeaders(lines []string) {
	s.headerMetadata = &types.EmailMetadata{
		Protocol: "SMTP",
		IsServer: false,
		Command:  "DATA_HEADERS",
	}

	for _, line := range lines {
		s.parser.ParseDataHeader(line, s.headerMetadata)
	}
}

// processDataContent emits the complete message with headers and body.
func (s *SMTPStream) processDataContent(headerLines []string) bool {
	metadata := s.headerMetadata
	if metadata == nil {
		metadata = &types.EmailMetadata{Protocol: "SMTP", MailFrom: s.envelope.MailFrom, RcptTo: append([]string(nil), s.envelope.RcptTo...)}
		for _, line := range headerLines {
			s.parser.ParseDataHeader(line, metadata)
		}
	}
	metadata.Command = "DATA_COMPLETE"
	if s.factory != nil && s.factory.captureBody {
		metadata.BodyPreview = sanitizeUTF8(s.bodyBuffer.String())
	}
	metadata.BodySize, metadata.BodyTruncated = s.bodySize, s.bodyTruncated
	return s.notify("", metadata, true)
}

// createSMTPStream creates a new SMTP stream.
func createSMTPStream(
	reader io.ReadCloser,
	ctx context.Context,
	factory *smtpStreamFactory,
	flow gopacket.Flow,
	reverseFlow gopacket.Flow,
	isFromServer bool,
	sessionID string,
) *SMTPStream {
	return &SMTPStream{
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
