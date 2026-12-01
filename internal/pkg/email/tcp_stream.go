package email

import (
	"context"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/endorses/lippycat/internal/pkg/capture"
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

// smtpCompletedMessageHandler receives the exact ordered byte frontier. Native
// hunter owners use it to keep later transactions out of asynchronous leases.
type smtpCompletedMessageHandler interface {
	HandleSMTPComplete(*types.EmailMetadata, int64, int64, int64, int64, smtpCompletionMark)
	HandleSMTPReset(*types.EmailMetadata, int64)
}

// Ordered parser commands carry native offsets to optional capture owners.
// Replacement MAIL/reset cannot sweep a later command already captured ahead
// of the parser worker.
type smtpOrderedCommandHandler interface {
	HandleSMTPCommand(*types.EmailMetadata, int64, int64, bool)
}

type smtpStreamFailureHandler interface {
	HandleSMTPFailure()
}

type smtpTerminalInputHandler interface {
	HandleSMTPTerminalInput()
}

type smtpOpaqueHandler interface {
	HandleSMTPOpaque(int64)
}

type smtpRunResult uint8

const (
	smtpRunFailed smtpRunResult = iota
	smtpRunEOF
	smtpRunOpaque
	smtpRunCanceled
	smtpRunFenced
)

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
	session      *smtpSession
	dataEnd      int64
	lineBegin    int64
	foldedHeader string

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
	retention      *smtpParserRetention // Required for native hunter parser allocations.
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
	if s.retention != nil {
		s.retention.drop(&s.retention.envelope)
	}
	s.pendingBytes = 0
	s.pending = false
	s.resetData()
}

// A rejected DATA command has not consumed the envelope. Keep its evidence and
// accumulated pending budget for a later DATA retry or additional recipient;
// transaction completion or an explicit reset releases that evidence.
func (s *SMTPStream) resetData() {
	s.inData = false
	s.dataEnd = 0
	s.foldedHeader = ""
	s.headerMetadata = nil
	if s.retention != nil {
		s.retention.drop(&s.retention.folded)
		s.retention.drop(&s.retention.header)
	}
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
			if completed, ok := s.factory.handler.(smtpCompletedMessageHandler); ok && metadata.Command == "DATA_COMPLETE" && s.session != nil {
				clientBegin, serverBegin, serverEnd, mark := s.session.completedRange(s.dataEnd, s.safeReader.consumed)
				completed.HandleSMTPComplete(metadata, clientBegin, s.safeReader.consumed, serverBegin, serverEnd, mark)
			} else if scoped, ok := s.factory.handler.(smtpCompletedMessageHandler); ok && !s.isFromServer && (metadata.Command == "RSET" || metadata.Command == "QUIT") {
				scoped.HandleSMTPReset(metadata, s.safeReader.consumed)
			} else if ordered, ok := s.factory.handler.(smtpOrderedCommandHandler); ok {
				ordered.HandleSMTPCommand(metadata, s.lineBegin, s.safeReader.consumed, s.isFromServer)
			} else {
				s.factory.handler.HandleSMTPLine(line, metadata, s.sessionID, s.flow)
			}
		}
	})
}

// stoppedResult must run before close: cleanup itself cancels the reader and
// changes its integrity state. An existing fence already owns its terminal loss.
func (s *SMTPStream) stoppedResult() smtpRunResult {
	if s.ctx.Err() != nil {
		return smtpRunCanceled
	}
	if s.safeReader.ownership != nil && s.safeReader.ownership.IntegrityFailed() {
		return smtpRunFenced
	}
	return smtpRunFailed
}

func (s *SMTPStream) run() (result smtpRunResult) {
	if s.factory != nil && s.factory.parserRetentionRequired && s.retention == nil {
		if handler, ok := s.factory.handler.(smtpStreamFailureHandler); ok {
			handler.HandleSMTPFailure()
		}
		if err := s.reader.Close(); err != nil {
			logger.Error("Close refused SMTP parser reader", "error", err)
		}
		return smtpRunFailed
	}
	s.safeReader = newSafeSMTPReader(s.reader, s.ctx)
	s.safeReader.smtpRetention = s.retention
	defer func() {
		if result == smtpRunFailed {
			if s.safeReader.ownership != nil {
				s.safeReader.ownership.FailInterpretation()
			}
			if s.session != nil {
				s.session.fail()
			}
			if s.factory != nil {
				if handler, ok := s.factory.handler.(smtpStreamFailureHandler); ok {
					handler.HandleSMTPFailure()
				}
			}
		}
		s.safeReader.close()
		s.resetTransaction()
		if s.retention != nil {
			// Detach the reader's 4096-byte bufio backing and native facade
			// before releasing startup ownership. The outer worker may still
			// be publishing its final original graph after run returns.
			s.safeReader, s.reader, s.factory, s.parser, s.session = nil, nil, nil, nil, nil
			s.sessionID = ""
		}
		s.retention.close()
	}()
	if s.session != nil {
		if reader, ok := s.reader.(*capture.TCPStreamReader); ok {
			s.session.setReader(reader, s.isFromServer)
		}
	}
	for {
		s.retention.nextLine()
		if s.ctx.Err() != nil {
			return smtpRunCanceled
		}
		if s.session != nil && s.session.quitReached(s.isFromServer, s.safeReader.consumed) {
			return s.drainTerminalInput(smtpRunEOF)
		}
		if s.session != nil && !s.session.allowRead(s.isFromServer, s.safeReader.consumed) {
			if !s.isFromServer && s.factory != nil {
				if handler, ok := s.factory.handler.(smtpOpaqueHandler); ok {
					if !s.safeReader.handoff(s.safeReader.consumed, false, func() { handler.HandleSMTPOpaque(s.safeReader.consumed) }) {
						return s.stoppedResult()
					}
				}
			}
			return s.drainTerminalInput(smtpRunOpaque)
		}
		begin := s.safeReader.consumed
		limit := DefaultMaxEmailPendingBytes
		if s.inData {
			limit = min(limit, s.pendingLimit()-s.pendingBytes)
		}
		raw, err := s.safeReader.readLineLimit(limit)
		if err != nil {
			if s.ctx.Err() != nil {
				return smtpRunCanceled
			}
			if err == io.EOF {
				if stopped := s.stoppedResult(); stopped == smtpRunFenced || stopped == smtpRunCanceled {
					return stopped
				}
				return smtpRunEOF
			}
			if err != io.EOF && s.ctx.Err() == nil {
				logger.Debug("SMTP stream read error", "error", err)
			}
			return s.stoppedResult()
		}
		line := strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
		s.lineBegin = begin
		if s.inData {
			if !s.retainLine(s.safeReader.consumed - begin) {
				return s.stoppedResult()
			}
			if line == "." {
				if !s.flushFoldedHeader() {
					return s.stoppedResult()
				}
				if s.session != nil && !s.session.waitData(s.ctx, s.dataEnd) {
					s.session.finishData(s.dataEnd)
					s.safeReader.discardThrough(s.safeReader.consumed)
					s.resetTransaction()
					continue
				}
				if !s.processDataContent(nil) {
					return s.stoppedResult()
				}
				if s.session != nil {
					s.session.finishData(s.dataEnd)
				}
				s.resetTransaction()
			} else if s.inBodyMode {
				if strings.HasPrefix(line, ".") {
					line = line[1:]
				}
				if !s.captureBodyLine(line) {
					return s.stoppedResult()
				}
			} else if line == "" {
				if !s.flushFoldedHeader() {
					return s.stoppedResult()
				}
				s.inBodyMode = true
			} else {
				if strings.HasPrefix(line, ".") {
					line = line[1:]
				}
				if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
					if !s.setFolded(line, true) {
						return s.stoppedResult()
					}
				} else {
					if !s.flushFoldedHeader() || !s.setFolded(line, false) {
						return s.stoppedResult()
					}
				}
			}
			continue
		}

		if !s.isFromServer && s.session != nil && s.session.continuation(s.safeReader.consumed) {
			s.safeReader.releaseRange(begin, s.safeReader.consumed)
			continue
		}
		if !s.parserWork(len(line)) {
			return s.stoppedResult()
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
				if !s.setEnvelope(metadata.MailFrom, nil, nil) {
					return s.stoppedResult()
				}
				retained = true
			case "RCPT":
				if !s.setEnvelope(s.envelope.MailFrom, s.envelope.RcptTo, metadata.RcptTo) {
					return s.stoppedResult()
				}
				retained = true
			case "DATA":
				// Each direction has its own parser. Enter client DATA here;
				// an observed server 354 remains a response diagnostic and cannot
				// place its independent server reader into client content mode.
				s.inData = true
				s.dataEnd = s.safeReader.consumed
				if !s.startHeaders() {
					return s.stoppedResult()
				}
				retained = true
			case "RSET", "QUIT":
				s.resetTransaction()
			}
			metadata.MailFrom = s.envelope.MailFrom
			if !s.recipientWorkspace(len(s.envelope.RcptTo)) {
				return s.stoppedResult()
			}
			metadata.RcptTo = make([]string, len(s.envelope.RcptTo))
			copy(metadata.RcptTo, s.envelope.RcptTo)
		}
		if retained && !s.retainLine(s.safeReader.consumed-begin) {
			return s.stoppedResult()
		}
		release := !s.pending
		if s.isFromServer && s.session != nil {
			release = false
		}
		if !s.notify(line, metadata, release) {
			return s.stoppedResult()
		}
		if s.isFromServer && s.session != nil {
			s.session.serverDone(begin, s.safeReader.consumed)
		}
		if !s.isFromServer && metadata.Command == "QUIT" {
			return s.drainTerminalInput(smtpRunEOF)
		}
		if !s.isFromServer && metadata.Command == "STARTTLS" && s.session != nil {
			s.session.waitTLS(s.ctx)
		}
		if !s.isFromServer && metadata.Command == "DATA" && s.session != nil && !s.session.waitData(s.ctx, s.dataEnd) {
			s.session.finishData(s.dataEnd)
			s.resetData()
			continue
		}
		if s.pending && !retained {
			s.safeReader.releaseRange(begin, s.safeReader.consumed)
		}
	}
}

// QUIT or accepted STARTTLS ends SMTP interpretation, not raw custody. Keep the
// existing worker/reader pin until native EOF while draining binary tails in
// bounded chunks. Each chunk releases only its own range: earlier authorizing
// server replies may still be needed by a delayed message completion.
func (s *SMTPStream) drainTerminalInput(eofResult smtpRunResult) smtpRunResult {
	if s.retention != nil && !s.retention.addWork(4096) {
		return s.stoppedResult()
	}
	var buffer [4096]byte
	for {
		begin := s.safeReader.consumed
		n, err := s.safeReader.Read(buffer[:])
		if n > 0 {
			if s.factory != nil {
				if handler, ok := s.factory.handler.(smtpTerminalInputHandler); ok {
					if !s.safeReader.handoff(s.safeReader.consumed, false, handler.HandleSMTPTerminalInput) {
						return s.stoppedResult()
					}
				}
			}
			s.safeReader.releaseRange(begin, s.safeReader.consumed)
		}
		if err != nil {
			if stopped := s.stoppedResult(); stopped != smtpRunFailed {
				return stopped
			}
			if err == io.EOF {
				return eofResult
			}
			return smtpRunFailed
		}
	}
}

func (s *SMTPStream) flushFoldedHeader() bool {
	if s.foldedHeader != "" {
		if s.retention == nil {
			s.parser.ParseDataHeader(s.foldedHeader, s.headerMetadata)
		} else {
			if !s.parserWork(len(s.foldedHeader)) {
				return false
			}
			if s.headerMetadata == nil && !s.startHeaders() {
				return false
			}
			next := *s.headerMetadata
			s.parser.ParseDataHeader(s.foldedHeader, &next)
			owned, ok := s.replaceMetadata(&next, &s.retention.header)
			if !ok {
				return false
			}
			s.headerMetadata = owned
			s.retention.drop(&s.retention.folded)
		}
		s.foldedHeader = ""
	}
	return true
}

// captureBodyLine adds a line to the body buffer if body capture is enabled.
func (s *SMTPStream) captureBodyLine(line string) bool {
	maxInt := int(^uint(0) >> 1)
	if s.bodySize < 0 || len(line) >= maxInt-s.bodySize {
		return false
	}
	hadBodyLine := s.bodySize != 0
	s.bodySize += len(line) + 1
	if s.factory == nil || !s.factory.captureBody || s.bodyTruncated {
		return true
	}
	maxBodySize := s.factory.maxBodySize
	if maxBodySize <= 0 {
		maxBodySize = 64 * 1024
	}
	if s.retention != nil {
		if hadBodyLine {
			complete, ok := s.retention.appendPreview("\n", maxBodySize)
			if !ok {
				return false
			}
			if !complete {
				s.bodyTruncated = true
				return true
			}
		}
		complete, ok := s.retention.appendPreview(line, maxBodySize)
		if !ok {
			return false
		}
		s.bodyTruncated = !complete
		return true
	}
	// Sanitize while appending, so replacement runes cannot expand an already
	// truncated byte buffer beyond the configured preview bound. Never split a
	// valid UTF-8 rune at that bound.
	// Empty body lines still separate later lines, even when the preview
	// builder has not accumulated any bytes yet.
	if hadBodyLine && !appendSMTPBodyPreview(&s.bodyBuffer, "\n", maxBodySize) {
		s.bodyTruncated = true
		return true
	}
	s.bodyTruncated = !appendSMTPBodyPreview(&s.bodyBuffer, line, maxBodySize)
	return true
}

// appendSMTPBodyPreview appends a valid UTF-8 prefix within limit bytes. Like
// strings.ToValidUTF8, one contiguous invalid byte run becomes one replacement
// rune. It does not allocate an expanded intermediate copy of the input.
func appendSMTPBodyPreview(dst *strings.Builder, text string, limit int) bool {
	for len(text) > 0 {
		runeValue, size := utf8.DecodeRuneInString(text)
		piece := text[:size]
		text = text[size:]
		if runeValue == utf8.RuneError && size == 1 {
			piece = "\uFFFD"
			for len(text) > 0 {
				next, n := utf8.DecodeRuneInString(text)
				if next != utf8.RuneError || n != 1 {
					break
				}
				text = text[n:]
			}
		}
		if len(piece) > limit-dst.Len() {
			return false
		}
		dst.WriteString(piece)
	}
	return true
}

// resetBodyCapture resets the body capture state for the next message.
func (s *SMTPStream) resetBodyCapture() {
	s.bodyBuffer.Reset()
	if s.retention != nil {
		s.retention.body = nil
		s.retention.drop(&s.retention.preview)
	}
	s.bodySize = 0
	s.bodyTruncated = false
	s.inBodyMode = false
}

// processDataHeaders parses header lines but does not emit.
// Headers are stored in headerMetadata for later use by processDataContent.
func (s *SMTPStream) processDataHeaders(lines []string) bool {
	if s.retention != nil {
		if !s.startHeaders() {
			return false
		}
		for _, line := range lines {
			if !s.setFolded(line, false) || !s.flushFoldedHeader() {
				return false
			}
		}
		return true
	}
	s.headerMetadata = &types.EmailMetadata{
		Protocol: "SMTP",
		IsServer: false,
		Command:  "DATA_HEADERS",
	}

	for _, line := range lines {
		s.parser.ParseDataHeader(line, s.headerMetadata)
	}
	return true
}

// processDataContent emits the complete message with headers and body.
func (s *SMTPStream) processDataContent(headerLines []string) bool {
	if s.retention != nil && s.retention.failed {
		return false
	}
	if s.retention != nil && s.headerMetadata == nil {
		if !s.processDataHeaders(headerLines) {
			return false
		}
	}
	metadata := s.headerMetadata
	if metadata == nil {
		metadata = &types.EmailMetadata{Protocol: "SMTP", MailFrom: s.envelope.MailFrom, RcptTo: append([]string(nil), s.envelope.RcptTo...)}
		for _, line := range headerLines {
			s.parser.ParseDataHeader(line, metadata)
		}
	}
	metadata.Command = "DATA_COMPLETE"
	if s.factory != nil && s.factory.captureBody {
		preview, ok := s.ownedPreview()
		if !ok {
			return false
		}
		metadata.BodyPreview = preview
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
