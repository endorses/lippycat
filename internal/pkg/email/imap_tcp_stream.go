package email

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
)

// IMAPMessageHandler processes IMAP lines after TCP reassembly.
type IMAPMessageHandler interface {
	// HandleIMAPLine is called for each complete IMAP line.
	HandleIMAPLine(line string, metadata *types.EmailMetadata, sessionID string, flow gopacket.Flow)
}

// IMAPStream represents a TCP stream that processes IMAP protocol.
type IMAPStream struct {
	reader       io.ReadCloser
	safeReader   *safeIMAPReader
	ctx          context.Context
	factory      *imapStreamFactory
	flow         gopacket.Flow
	reverseFlow  gopacket.Flow
	createdAt    time.Time
	isFromServer bool
	sessionID    string
	parser       *IMAPParser
	retention    *smtpParserRetention
	parserFailed bool
}

type safeIMAPReader = safeMailReader

func newSafeIMAPReader(reader io.Reader, ctx context.Context) *safeIMAPReader {
	return newSafeMailReader(reader, ctx)
}

func (s *IMAPStream) pendingLimit() int {
	if s.factory != nil && s.factory.maxPendingBytes > 0 {
		return s.factory.maxPendingBytes
	}
	return DefaultMaxEmailPendingBytes
}
func (s *IMAPStream) emit(line string, metadata *types.EmailMetadata, release bool) bool {
	return s.safeReader.handoff(s.safeReader.consumed, release, func() {
		if s.factory != nil && s.factory.handler != nil {
			s.factory.handler.HandleIMAPLine(line, metadata, s.sessionID, s.flow)
		}
	})
}

func (s *IMAPStream) run() {
	s.parserFailed = true
	s.safeReader = newSafeIMAPReader(s.reader, s.ctx)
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
			s.safeReader, s.reader, s.factory, s.parser = nil, nil, nil, nil
			s.sessionID = ""
			s.retention.close()
		}
	}()
	for {
		s.retention.nextLine()
		raw, err := s.safeReader.readLineLimit(s.pendingLimit())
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
		prefix, count, literal, err := imapLiteralMarker(line)
		if err != nil {
			return
		}
		if !literal {
			metadata := &types.EmailMetadata{}
			if s.parser.ParseLine(line, metadata, s.isFromServer) {
				if !s.emit(line, metadata, true) {
					return
				}
			} else {
				s.safeReader.discardThrough(s.safeReader.consumed)
			}
			continue
		}
		// The marker remains authoritative until exactly the declared original
		// bytes arrive. CRLF, binary bytes and following responses are not rewritten.
		if count > uint64(s.pendingLimit()-len(raw)) {
			return
		}
		if s.retention != nil && (!s.retention.addWork(int(count)) || !mailParserWork(s.retention, int(count))) {
			return
		}
		metadata := &types.EmailMetadata{}
		if s.parser.ParseLine(prefix, metadata, s.isFromServer) {
			if !s.emit(prefix, metadata, false) {
				return
			}
		}
		content := make([]byte, int(count))
		if _, err := io.ReadFull(s.safeReader, content); err != nil {
			return
		}
		metadata = &types.EmailMetadata{Protocol: "IMAP", IsServer: s.isFromServer}
		for _, header := range strings.Split(string(content), "\n") {
			header = strings.TrimSuffix(header, "\r")
			if header == "" {
				break
			}
			s.parser.ParseLine(header, metadata, s.isFromServer)
		}
		if !s.emit(string(content), metadata, true) {
			return
		}
	}
}

// imapLiteralMarker validates decimal sizes without truncation or wrapping.
func imapLiteralMarker(line string) (string, uint64, bool, error) {
	if !strings.HasSuffix(line, "}") {
		return "", 0, false, nil
	}
	open := strings.LastIndexByte(line, '{')
	if open < 0 {
		return "", 0, false, nil
	}
	digits := strings.TrimSuffix(line[open+1:len(line)-1], "+")
	if digits == "" {
		return "", 0, true, fmt.Errorf("invalid IMAP literal length")
	}
	for _, c := range digits {
		if c < '0' || c > '9' {
			return "", 0, true, fmt.Errorf("invalid IMAP literal length")
		}
	}
	count, err := strconv.ParseUint(digits, 10, 64)
	return line[:open], count, true, err
}

// createIMAPStream creates a new IMAP stream.
func createIMAPStream(
	reader io.ReadCloser,
	ctx context.Context,
	factory *imapStreamFactory,
	flow gopacket.Flow,
	reverseFlow gopacket.Flow,
	isFromServer bool,
	sessionID string,
) *IMAPStream {
	return &IMAPStream{
		reader:       reader,
		ctx:          ctx,
		factory:      factory,
		flow:         flow,
		reverseFlow:  reverseFlow,
		isFromServer: isFromServer,
		sessionID:    sessionID,
		createdAt:    time.Now(),
		parser:       NewIMAPParser(),
	}
}
