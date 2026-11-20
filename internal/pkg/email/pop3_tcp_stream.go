package email

import (
	"context"
	"io"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
)

// POP3MessageHandler processes POP3 lines after TCP reassembly.
type POP3MessageHandler interface {
	// HandlePOP3Line is called for each complete POP3 line.
	HandlePOP3Line(line string, metadata *types.EmailMetadata, sessionID string, flow gopacket.Flow)
}

// POP3Stream represents a TCP stream that processes POP3 protocol.
type POP3Stream struct {
	session      *pop3Session
	reader       io.ReadCloser
	safeReader   *safePOP3Reader
	ctx          context.Context
	factory      *pop3StreamFactory
	flow         gopacket.Flow
	reverseFlow  gopacket.Flow
	createdAt    time.Time
	isFromServer bool
	sessionID    string
	parser       *POP3Parser
	retention    *smtpParserRetention
	parserFailed bool

	// Multi-line response state
	inMultiline   bool            // In multi-line response (LIST, UIDL, RETR, TOP, CAPA)
	lastCommand   string          // Last command from client
	bodyBuffer    strings.Builder // Buffer for message body (RETR/TOP)
	bodySize      int             // Total body size
	bodyLineSeen  bool
	bodyTruncated bool
	inHeaders     bool // Still in headers section (RETR/TOP)
}

type safePOP3Reader = safeMailReader

func newSafePOP3Reader(reader io.Reader, ctx context.Context) *safePOP3Reader {
	return newSafeMailReader(reader, ctx)
}
func (s *POP3Stream) pendingLimit() int {
	if s.factory != nil && s.factory.maxPendingBytes > 0 {
		return s.factory.maxPendingBytes
	}
	return DefaultMaxEmailPendingBytes
}
func (s *POP3Stream) emit(line string, m *types.EmailMetadata, release bool) bool {
	return s.safeReader.handoff(s.safeReader.consumed, release, func() {
		if s.factory != nil && s.factory.handler != nil {
			s.factory.handler.HandlePOP3Line(line, m, s.sessionID, s.flow)
		}
	})
}
func (s *POP3Stream) run() {
	s.parserFailed = true
	s.safeReader = newSafePOP3Reader(s.reader, s.ctx)
	s.safeReader.smtpRetention = s.retention
	defer func() {
		if s.ctx.Err() != nil || s.safeReader.ownership != nil && s.safeReader.ownership.IntegrityFailed() {
			s.parserFailed = false
		}
		if s.parserFailed && s.safeReader.ownership != nil {
			s.safeReader.ownership.FailInterpretation()
		}
		s.safeReader.close()
		if s.retention != nil {
			s.bodyBuffer = strings.Builder{}
			s.safeReader, s.reader, s.factory, s.parser, s.session = nil, nil, nil, nil, nil
			s.sessionID = ""
			s.retention.close()
		}
	}()
	if s.session != nil && !s.isFromServer {
		if r, ok := s.reader.(*capture.TCPStreamReader); ok {
			s.session.setClientReader(r)
		}
	}
	var command pop3Command
	var hasCommand bool
	var transactionStart int64
	for {
		s.retention.nextLine()
		limit := s.pendingLimit()
		if s.inMultiline {
			limit -= int(s.safeReader.consumed - transactionStart)
		}
		begin := s.safeReader.consumed
		if s.session != nil && s.isFromServer {
			s.session.serverThrough(begin)
		}
		raw, err := s.safeReader.readLineLimit(limit)
		if err != nil {
			if err == io.EOF {
				s.parserFailed = false
			}
			return
		}
		if !mailParserWork(s.retention, len(raw)) {
			return
		}
		line := strings.TrimRight(raw, "\r\n")
		if s.inMultiline {
			if line == "." {
				s.inMultiline = false
				if command.content {
					m := &types.EmailMetadata{Protocol: "POP3", IsServer: true, POP3Status: "+OK", POP3Command: command.name, BodySize: s.bodySize}
					content := s.bodyBuffer.String()
					if s.retention != nil {
						if !s.retention.addWork(len(s.retention.body)) || !mailParserWork(s.retention, len(s.retention.body)) {
							return
						}
						content = string(s.retention.body)
					}
					s.extractHeadersFromBody(content, m)
					m.BodyPreview = content
					m.BodyTruncated = s.bodyTruncated
					if !s.emit("", m, true) {
						return
					}
				} else {
					s.safeReader.discardThrough(s.safeReader.consumed)
				}
				if hasCommand {
					if !s.session.finish() {
						return
					}
				}
				s.bodyBuffer = strings.Builder{}
				if s.retention != nil {
					s.retention.body = nil
					s.retention.drop(&s.retention.preview)
				}
				s.bodySize = 0
				s.bodyLineSeen, s.bodyTruncated = false, false
				hasCommand = false
				continue
			}
			if strings.HasPrefix(line, "..") {
				line = line[1:]
			}
			if len(line) >= int(^uint(0)>>1)-s.bodySize {
				return
			}
			s.bodySize += len(line) + 1
			if command.content {
				hadLine := s.bodyLineSeen
				s.bodyLineSeen = true
				if s.factory != nil && s.factory.captureBody && !s.bodyTruncated {
					if s.retention != nil {
						if hadLine {
							complete, ok := s.retention.appendPreview("\n", s.factory.maxBodySize)
							if !ok {
								return
							}
							s.bodyTruncated = !complete
						}
						if !s.bodyTruncated {
							complete, ok := s.retention.appendPreview(line, s.factory.maxBodySize)
							if !ok {
								return
							}
							s.bodyTruncated = !complete
						}
					} else {
						if hadLine && !appendSMTPBodyPreview(&s.bodyBuffer, "\n", s.factory.maxBodySize) {
							s.bodyTruncated = true
						} else {
							s.bodyTruncated = !appendSMTPBodyPreview(&s.bodyBuffer, line, s.factory.maxBodySize)
						}
					}
				}
				if s.inHeaders {
					if line == "" {
						s.inHeaders = false
					} else {
						m := &types.EmailMetadata{Protocol: "POP3", IsServer: true}
						s.parser.ParseLine(line, m, true)
						if !s.emit(line, m, false) {
							return
						}
					}
				}
			} else {
				m := &types.EmailMetadata{Protocol: "POP3", IsServer: true}
				s.parser.ParseLine(line, m, true)
				if !s.emit(line, m, false) {
					return
				}
			}
			continue
		}
		m := &types.EmailMetadata{}
		recognized := s.parser.ParseLine(line, m, s.isFromServer)
		if !s.isFromServer {
			if s.session != nil && s.session.clientContinuation(begin) {
				s.session.clientThrough(s.safeReader.consumed)
				continue
			}
			// Observed commands remain authoritative until their response, including
			// when the client worker is scheduled after the server worker.
			if recognized {
				if !s.emit(line, m, s.session == nil) {
					return
				}
			} else if s.session == nil {
				s.safeReader.discardThrough(s.safeReader.consumed)
			}
			if s.session != nil {
				s.session.clientThrough(s.safeReader.consumed)
			}
			continue
		}
		status := line == "+OK" || strings.HasPrefix(line, "+OK ") || line == "-ERR" || strings.HasPrefix(line, "-ERR ")
		hasCommand = false
		if s.session != nil && status {
			command, hasCommand = s.session.first(begin)
		}
		startMultiline := recognized && m.POP3Status == "+OK" && hasCommand && command.multiline
		if recognized {
			if !s.emit(line, m, !startMultiline) {
				return
			}
		} else {
			s.safeReader.discardThrough(s.safeReader.consumed)
			continue
		}
		if startMultiline {
			s.inMultiline = true
			s.inHeaders = command.content
			transactionStart = s.safeReader.consumed - int64(len(raw))
			s.bodyBuffer = strings.Builder{}
			if s.retention != nil {
				s.retention.body = nil
				s.retention.drop(&s.retention.preview)
			}
			s.bodySize = 0
			s.bodyLineSeen, s.bodyTruncated = false, false
		} else if hasCommand {
			if !s.session.finish() {
				return
			}
			hasCommand = false
		}
	}
}

// extractHeadersFromBody parses email headers from message body content.
func (s *POP3Stream) extractHeadersFromBody(body string, metadata *types.EmailMetadata) {
	lines := strings.Split(body, "\n")

	for _, line := range lines {
		if line == "" {
			break // End of headers
		}
		// Use POP3 parser's regex patterns
		s.parser.ParseLine(line, metadata, true)
	}
}

// createPOP3Stream creates a new POP3 stream.
func createPOP3Stream(
	reader io.ReadCloser,
	ctx context.Context,
	factory *pop3StreamFactory,
	flow gopacket.Flow,
	reverseFlow gopacket.Flow,
	isFromServer bool,
	sessionID string,
) *POP3Stream {
	return &POP3Stream{
		reader:       reader,
		ctx:          ctx,
		factory:      factory,
		flow:         flow,
		reverseFlow:  reverseFlow,
		isFromServer: isFromServer,
		sessionID:    sessionID,
		createdAt:    time.Now(),
		parser:       NewPOP3Parser(),
	}
}
