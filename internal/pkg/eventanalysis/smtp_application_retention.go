package eventanalysis

import (
	"math"
	"strings"
	"unsafe"

	"github.com/endorses/lippycat/api/gen/data"
	emailparser "github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/types"
)

// These claims cover application parsing and synchronous SMTP projections only.
// Source evidence/control and dispatcher custody have separate owners. MIME
// parsing, attachment decoding and file-analysis scratch remain separate custody.
type smtpApplicationRetention struct {
	parserBytes, metadataBytes, foldedBytes, previewBytes uint64
	preview                                               []byte
}

func (s *applicationStream) ensureSMTPParser() bool {
	if s.email != nil {
		return true
	}
	n := uint64(unsafe.Sizeof(emailparser.Parser{}))
	if !s.smtpRetentionBudget().reserve(n, "metadata") {
		return false
	}
	s.email = emailparser.NewParser()
	s.smtpApplicationRetention.parserBytes = n
	return true
}

// DATA lines do not invoke the command parser. Their UTF-8 preview scanner
// allocates only explicitly reserved output backing, so no regexp/Fields scratch
// is charged until a complete folded header is actually parsed.
func (s *applicationStream) beginSMTPRawLine(n int) (func(), bool) {
	b := s.smtpRetentionBudget()
	if n < 0 {
		return nil, b.reject("workspace")
	}
	if !b.reserve(uint64(n), "workspace") {
		return nil, false
	}
	return func() { b.release(uint64(n)) }, true
}

func (s *applicationStream) beginSMTPLine(n int) (func(), bool) {
	return s.smtpParseScratch(n, true)
}

func (s *applicationStream) smtpParseScratch(n int, rawCopy bool) (func(), bool) {
	cost, ok := emailparser.SMTPParseWorkspace(n)
	b := s.smtpRetentionBudget()
	if !ok || n < 0 || cost > math.MaxInt-n {
		return nil, b.reject("workspace")
	}
	claim := uint64(cost)
	if rawCopy {
		claim += uint64(n)
	}
	if !b.reserve(claim, "workspace") {
		return nil, false
	}
	return func() { b.release(claim) }, true
}

func (s *applicationStream) replaceSMTPMetadata(next *types.EmailMetadata) bool {
	cost, ok := emailparser.SMTPMetadataCost(next)
	b := s.smtpRetentionBudget()
	if !ok {
		return b.reject("metadata")
	}
	if !b.reserve(uint64(cost), "metadata") {
		return false
	}
	owned := emailparser.CloneSMTPMetadata(next)
	s.emailMetadata = *owned
	b.release(s.smtpApplicationRetention.metadataBytes)
	s.smtpApplicationRetention.metadataBytes = uint64(cost)
	return true
}

func (s *applicationStream) setSMTPEnvelope(from string, extra []string) bool {
	old := s.emailMetadata.RcptTo
	if len(extra) > math.MaxInt-len(old) {
		return s.smtpRetentionBudget().reject("metadata")
	}
	count := len(old) + len(extra)
	if count > math.MaxInt/int(unsafe.Sizeof("")) {
		return s.smtpRetentionBudget().reject("metadata")
	}
	scratch := uint64(count) * uint64(unsafe.Sizeof(""))
	b := s.smtpRetentionBudget()
	if !b.reserve(scratch, "workspace") {
		return false
	}
	defer b.release(scratch)
	var recipients []string
	if count != 0 {
		recipients = make([]string, count)
	}
	copy(recipients, old)
	copy(recipients[len(old):], extra)
	next := s.emailMetadata
	next.MailFrom, next.RcptTo = from, recipients
	return s.replaceSMTPMetadata(&next)
}

func (s *applicationStream) setSMTPFolded(line string, continuation bool) bool {
	text := line
	size := len(text)
	if continuation {
		text = strings.TrimSpace(line)
		if len(text) >= math.MaxInt-len(s.smtpFoldedHeader) {
			return s.smtpRetentionBudget().reject("metadata")
		}
		size = len(s.smtpFoldedHeader) + 1 + len(text)
	}
	b := s.smtpRetentionBudget()
	if !b.reserve(uint64(size), "metadata") {
		return false
	}
	if continuation {
		s.smtpFoldedHeader = s.smtpFoldedHeader + " " + text
	} else {
		s.smtpFoldedHeader = strings.Clone(text)
	}
	b.release(s.smtpApplicationRetention.foldedBytes)
	s.smtpApplicationRetention.foldedBytes = uint64(size)
	return true
}

func (s *applicationStream) appendSMTPPreview(text string, limit int) (complete, admitted bool) {
	r := &s.smtpApplicationRetention
	size := len(r.preview)
	complete = true
	for remaining := text; len(remaining) > 0; {
		piece, rest := emailparser.SMTPPreviewPiece(remaining)
		remaining = rest
		if len(piece) > limit-size {
			complete = false
			break
		}
		size += len(piece)
	}
	if size > cap(r.preview) {
		capacity := max(size, min(limit, max(1, cap(r.preview))*2))
		b := s.smtpRetentionBudget()
		if !b.reserve(uint64(capacity), "buffer") {
			return false, false
		}
		next := make([]byte, len(r.preview), capacity)
		copy(next, r.preview)
		r.preview = next
		b.release(r.previewBytes)
		r.previewBytes = uint64(capacity)
	}
	for len(text) > 0 && len(r.preview) < size {
		piece, rest := emailparser.SMTPPreviewPiece(text)
		text = rest
		r.preview = append(r.preview, piece...)
	}
	return complete, true
}

func (s *applicationStream) captureSMTPBody(line string) bool {
	hadBodyLine := s.smtpBodySize != 0
	s.smtpBodySize += len(line) + 1
	capture, limit := s.runtime.smtpPreviewSettings()
	if !capture || s.smtpBodyTruncated {
		return true
	}
	// Preserve the unbounded legacy builder surface for dedicated profiles.
	if s.smtpRetentionBudget() == nil {
		if hadBodyLine && !emailparser.AppendSMTPBodyPreview(&s.smtpBody, "\n", int(limit)) {
			s.smtpBodyTruncated = true
			return true
		}
		s.smtpBodyTruncated = !emailparser.AppendSMTPBodyPreview(&s.smtpBody, line, int(limit))
		return true
	}
	if hadBodyLine {
		complete, ok := s.appendSMTPPreview("\n", int(limit))
		if !ok {
			return false
		}
		if !complete {
			s.smtpBodyTruncated = true
			return true
		}
	}
	complete, ok := s.appendSMTPPreview(line, int(limit))
	s.smtpBodyTruncated = !complete
	return ok
}

// Projection strings borrow persistent metadata, which remains charged until
// this synchronous handoff returns. Both recipient descriptor arrays and the
// optional immutable preview coexist with their source backing during emission.
func (s *applicationStream) emitSMTPMetadata(mark reassemblyMark, completion bool) bool {
	count := len(s.emailMetadata.RcptTo)
	const fixed = uint64(unsafe.Sizeof(data.EmailMetadata{})) + uint64(unsafe.Sizeof(data.PacketMetadata{})) + uint64(unsafe.Sizeof(events.SMTPEvent{})) + uint64(unsafe.Sizeof(types.EmailMetadata{}))
	if uint64(count) > (math.MaxUint64-fixed)/(2*uint64(unsafe.Sizeof(""))) {
		return s.smtpRetentionBudget().reject("metadata")
	}
	cost := fixed + 2*uint64(count)*uint64(unsafe.Sizeof(""))
	capturePreview, _ := s.runtime.smtpPreviewSettings()
	preview := completion && capturePreview
	if preview {
		bytes := uint64(len(s.smtpApplicationRetention.preview))
		if bytes > math.MaxUint64-cost {
			return s.smtpRetentionBudget().reject("metadata")
		}
		cost += bytes
	}
	b := s.smtpRetentionBudget()
	if !b.reserve(cost, "metadata") {
		return false
	}
	defer b.release(cost)
	recipients := make([]string, count)
	copy(recipients, s.emailMetadata.RcptTo)
	metadata := &data.EmailMetadata{MailFrom: s.emailMetadata.MailFrom, RcptTo: recipients}
	if completion {
		metadata.Subject, metadata.MessageId, metadata.ContentType = s.emailMetadata.Subject, s.emailMetadata.MessageID, s.emailMetadata.ContentType
		metadata.BodySize, metadata.BodyTruncated = int32(s.smtpBodySize), s.smtpBodyTruncated
		if preview {
			if b == nil {
				metadata.BodyPreview = s.smtpBody.String()
			} else {
				metadata.BodyPreview = string(s.smtpApplicationRetention.preview)
			}
		}
	}
	var completed *types.EmailMetadata
	if completion {
		message := s.emailMetadata
		message.Protocol = "SMTP"
		message.BodyPreview, message.BodySize, message.BodyTruncated = metadata.BodyPreview, s.smtpBodySize, s.smtpBodyTruncated
		completed = &message
	}
	s.emitApplicationCompletion(mark.ctx, mark.ci, &data.PacketMetadata{Email: metadata}, nil, nil, false, completed)
	return true
}

func (s *applicationStream) releaseSMTPApplication(parser bool) {
	r := &s.smtpApplicationRetention
	claim := r.metadataBytes + r.foldedBytes + r.previewBytes
	s.emailMetadata = types.EmailMetadata{}
	s.smtpFoldedHeader = ""
	s.smtpBody = strings.Builder{}
	r.preview = nil
	r.metadataBytes, r.foldedBytes, r.previewBytes = 0, 0, 0
	if parser {
		s.email = nil
		claim += r.parserBytes
		r.parserBytes = 0
	}
	s.smtpRetentionBudget().release(claim)
}
