package email

import (
	"bufio"
	"errors"
	"math"
	"strings"
	"unicode/utf8"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/types"
)

var errSMTPParserRetention = errors.New("SMTP parser metadata reservation refused")

// Startup includes the known bufio backing and logical parser/reader descriptors.
// The native facade includes one completion-handler pointer descriptor; its
// generation already owns the capture identity, so no tuple text is formatted.
// Fixed regexp programs are immutable package-owned configuration. Runtime and
// allocator bookkeeping are outside MailBufferStore's logical byte contract.
const smtpParserStartupBytes = 4096 + int(unsafe.Sizeof(smtpParserRetention{})) + int(unsafe.Sizeof(SMTPStream{})) + int(unsafe.Sizeof(smtpStreamFactory{})) + int(unsafe.Sizeof(uintptr(0))) + int(unsafe.Sizeof(safeMailReader{})) + int(unsafe.Sizeof(bufio.Reader{})) + int(unsafe.Sizeof(Parser{}))

type smtpParserRetention struct {
	quota                                         smtpOwnershipQuota
	line, work, envelope, header, folded, preview int
	body                                          []byte
	failed                                        bool
}

func newSMTPParserRetention(quota smtpOwnershipQuota) *smtpParserRetention {
	return newMailParserRetention(quota, smtpParserStartupBytes)
}

func newMailParserRetention(quota smtpOwnershipQuota, startupBytes int) *smtpParserRetention {
	if quota == nil {
		return nil
	}
	if startupBytes < 0 || !quota.Grow(startupBytes) {
		quota.Release()
		return nil
	}
	return &smtpParserRetention{quota: quota}
}
func (r *smtpParserRetention) grow(n int) bool {
	if r == nil {
		return true
	}
	if n < 0 || r.failed || !r.quota.Grow(n) {
		r.failed = true
		return false
	}
	return true
}
func (r *smtpParserRetention) drop(slot *int) {
	if *slot != 0 {
		if !r.quota.Shrink(*slot) {
			panic("SMTP parser reservation release mismatch")
		}
		*slot = 0
	}
}
func (r *smtpParserRetention) addWork(n int) bool {
	if r == nil {
		return true
	}
	if n < 0 || n > math.MaxInt-r.work || !r.grow(n) {
		r.failed = true
		return false
	}
	r.work += n
	return true
}
func (r *smtpParserRetention) nextLine() {
	if r != nil {
		r.drop(&r.line)
		r.drop(&r.work)
	}
}
func (r *smtpParserRetention) close() {
	if r != nil {
		r.body = nil
		r.quota.Release()
	}
}

// The reader hook owns explicit capacities, including old/new arrays during
// growth and the immutable returned string during conversion. It does not keep
// bufio's borrowed ReadSlice referent beyond the copy.
func (r *smtpParserRetention) readLine(reader *safeMailReader, limit int) (string, error) {
	if limit <= 0 {
		return "", errors.New("email pending byte limit exceeded")
	}
	var backing []byte
	charged := 0
	defer func() {
		if charged != 0 {
			if !r.quota.Shrink(charged) {
				panic("SMTP line reservation release mismatch")
			}
		}
	}()
	for {
		if err := reader.ctx.Err(); err != nil {
			return "", err
		}
		part, err := reader.bufReader.ReadSlice('\n')
		if countErr := reader.count(len(part)); countErr != nil {
			return "", countErr
		}
		if len(part) > limit-len(backing) {
			return "", errors.New("email pending byte limit exceeded")
		}
		needed := len(backing) + len(part)
		if needed > cap(backing) {
			capacity := smtpNextCapacity(cap(backing), needed, limit)
			if !r.grow(capacity) {
				return "", errSMTPParserRetention
			}
			next := make([]byte, len(backing), capacity)
			copy(next, backing)
			if charged != 0 && !r.quota.Shrink(charged) {
				panic("SMTP line replacement release mismatch")
			}
			backing, charged = next, capacity
		}
		backing = append(backing, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if !r.grow(len(backing)) {
			return "", errSMTPParserRetention
		}
		result := string(backing)
		r.line = len(backing)
		return result, err
	}
}
func smtpParseWorkspace(n int) (int, bool) {
	// Unicode case conversion, regexp capture descriptors and split fields may
	// coexist with the raw line. This source-derived envelope is reserved before
	// invoking the existing pure parser, not after its temporary allocations.
	// 32 bytes per input byte covers two coexisting Unicode uppercase/sanitized
	// extents (8*n), Fields descriptors (at most n/2+1 strings: 8*n),
	// and another complete set of temporary field/capture strings (16*n).
	// The fixed envelope covers EmailMetadata plus the three bounded regexp
	// capture-result arrays. Immutable regexp programs are shared configuration.
	const fixed = int(unsafe.Sizeof(types.EmailMetadata{})) + 512
	if n < 0 || n > (math.MaxInt-fixed)/32 {
		return 0, false
	}
	return 32*n + fixed, true
}
func (s *SMTPStream) parserWork(n int) bool {
	return mailParserWork(s.retention, n)
}

func mailParserWork(retention *smtpParserRetention, n int) bool {
	if retention == nil {
		return true
	}
	cost, ok := smtpParseWorkspace(n)
	return ok && retention.addWork(cost)
}

func smtpMetadataCost(m *types.EmailMetadata) (int, bool) {
	if m == nil {
		return 0, true
	}
	total := int(unsafe.Sizeof(types.EmailMetadata{}))
	add := func(n int) bool {
		if n < 0 || n > math.MaxInt-total {
			return false
		}
		total += n
		return true
	}
	for _, value := range smtpMetadataStrings(m) {
		if !add(len(value)) {
			return 0, false
		}
	}
	for _, list := range [][]string{m.RcptTo, m.IMAPFlags} {
		if len(list) > math.MaxInt/int(unsafe.Sizeof("")) || !add(len(list)*int(unsafe.Sizeof(""))) {
			return 0, false
		}
		for _, value := range list {
			if !add(len(value)) {
				return 0, false
			}
		}
	}
	return total, true
}
func smtpMetadataStrings(m *types.EmailMetadata) [19]string {
	return [...]string{m.Protocol, m.MailFrom, m.Subject, m.MessageID, m.ContentType, m.Command, m.ResponseText, m.AuthMethod, m.AuthUser, m.SessionID, m.ServerBanner, m.ClientHelo, m.BodyPreview, m.IMAPTag, m.IMAPCommand, m.IMAPMailbox, m.IMAPStatus, m.POP3Command, m.POP3Status}
}
func cloneSMTPMetadata(m *types.EmailMetadata) *types.EmailMetadata {
	next := *m
	fields := []*string{&next.Protocol, &next.MailFrom, &next.Subject, &next.MessageID, &next.ContentType, &next.Command, &next.ResponseText, &next.AuthMethod, &next.AuthUser, &next.SessionID, &next.ServerBanner, &next.ClientHelo, &next.BodyPreview, &next.IMAPTag, &next.IMAPCommand, &next.IMAPMailbox, &next.IMAPStatus, &next.POP3Command, &next.POP3Status}
	for _, field := range fields {
		*field = strings.Clone(*field)
	}
	if m.RcptTo != nil {
		next.RcptTo = make([]string, len(m.RcptTo))
		for i, v := range m.RcptTo {
			next.RcptTo[i] = strings.Clone(v)
		}
	}
	if m.IMAPFlags != nil {
		next.IMAPFlags = make([]string, len(m.IMAPFlags))
		for i, v := range m.IMAPFlags {
			next.IMAPFlags[i] = strings.Clone(v)
		}
	}
	return &next
}
func (s *SMTPStream) replaceMetadata(m *types.EmailMetadata, slot *int) (*types.EmailMetadata, bool) {
	if s.retention == nil {
		return m, true
	}
	cost, ok := smtpMetadataCost(m)
	if !ok || !s.retention.grow(cost) {
		return nil, false
	}
	next := cloneSMTPMetadata(m)
	s.retention.drop(slot)
	*slot = cost
	return next, true
}
func (s *SMTPStream) setFolded(line string, continuation bool) bool {
	if s.retention == nil {
		if continuation {
			s.foldedHeader += " " + strings.TrimSpace(line)
		} else {
			s.foldedHeader = line
		}
		return true
	}
	text := line
	size := len(text)
	if continuation {
		text = strings.TrimSpace(line)
		if len(text) >= math.MaxInt-len(s.foldedHeader) {
			return false
		}
		size = len(s.foldedHeader) + 1 + len(text)
	}
	if !s.retention.grow(size) {
		return false
	}
	var next string
	if continuation {
		next = s.foldedHeader + " " + text
	} else {
		next = strings.Clone(text)
	}
	s.retention.drop(&s.retention.folded)
	s.retention.folded = size
	s.foldedHeader = next
	return true
}

// Each accepted rune's size is measured before reserving the chosen backing
// capacity. Invalid byte runs retain the same one-replacement-rune semantics.
func smtpPreviewPiece(text string) (piece string, rest string) {
	value, n := utf8.DecodeRuneInString(text)
	piece, rest = text[:n], text[n:]
	if value == utf8.RuneError && n == 1 {
		piece = "\uFFFD"
		for len(rest) > 0 {
			value, n = utf8.DecodeRuneInString(rest)
			if value != utf8.RuneError || n != 1 {
				break
			}
			rest = rest[n:]
		}
	}
	return
}
func (r *smtpParserRetention) appendPreview(text string, limit int) (bool, bool) {
	size := len(r.body)
	complete := true
	for remaining := text; len(remaining) > 0; {
		piece, rest := smtpPreviewPiece(remaining)
		remaining = rest
		if len(piece) > limit-size {
			complete = false
			break
		}
		size += len(piece)
	}
	if size > cap(r.body) {
		capacity := smtpNextCapacity(cap(r.body), size, limit)
		if !r.grow(capacity) {
			return false, false
		}
		next := make([]byte, len(r.body), capacity)
		copy(next, r.body)
		r.drop(&r.preview)
		r.preview = capacity
		r.body = next
	}
	for len(text) > 0 && len(r.body) < size {
		piece, rest := smtpPreviewPiece(text)
		text = rest
		r.body = append(r.body, piece...)
	}
	return complete, true
}
func (s *SMTPStream) ownedPreview() (string, bool) {
	if s.retention == nil {
		return s.bodyBuffer.String(), true
	}
	if !s.retention.addWork(len(s.retention.body)) {
		return "", false
	}
	return string(s.retention.body), true
}

func (s *SMTPStream) recipientWorkspace(count int) bool {
	if s.retention == nil {
		return true
	}
	if count < 0 || count > math.MaxInt/int(unsafe.Sizeof("")) {
		return false
	}
	return s.retention.addWork(count * int(unsafe.Sizeof("")))
}
func (s *SMTPStream) setEnvelope(from string, prior, extra []string) bool {
	if len(extra) > math.MaxInt-len(prior) || !s.recipientWorkspace(len(prior)+len(extra)) {
		return false
	}
	recipients := make([]string, len(prior)+len(extra))
	copy(recipients, prior)
	copy(recipients[len(prior):], extra)
	next := types.EmailMetadata{MailFrom: from, RcptTo: recipients}
	if s.retention == nil {
		s.envelope = next
		return true
	}
	owned, ok := s.replaceMetadata(&next, &s.retention.envelope)
	if !ok {
		return false
	}
	s.envelope = *owned
	return true
}
func (s *SMTPStream) startHeaders() bool {
	next := types.EmailMetadata{Protocol: "SMTP", Command: "DATA_HEADERS", MailFrom: s.envelope.MailFrom, RcptTo: s.envelope.RcptTo}
	if s.retention == nil {
		next.RcptTo = append([]string(nil), next.RcptTo...)
		s.headerMetadata = &next
		return true
	}
	owned, ok := s.replaceMetadata(&next, &s.retention.header)
	if !ok {
		return false
	}
	s.headerMetadata = owned
	return true
}
func smtpNextCapacity(old, needed, limit int) int {
	if old >= limit-old {
		return max(needed, limit)
	}
	return max(needed, min(limit, max(1, old)*2))
}

// SMTPParseWorkspace returns the checked logical scratch envelope for parsing a
// line of n bytes. The caller must reserve it before invoking Parser methods.
func SMTPParseWorkspace(n int) (int, bool) { return smtpParseWorkspace(n) }

// SMTPMetadataCost measures a deep, exact-capacity owned metadata copy.
func SMTPMetadataCost(m *types.EmailMetadata) (int, bool) { return smtpMetadataCost(m) }

// CloneSMTPMetadata detaches all string and slice backing. Callers enforcing a
// budget must reserve SMTPMetadataCost before calling it.
func CloneSMTPMetadata(m *types.EmailMetadata) *types.EmailMetadata { return cloneSMTPMetadata(m) }

// SMTPPreviewPiece returns the next sanitized preview rune without allocating.
// Invalid byte runs produce a single replacement rune, matching native SMTP.
func SMTPPreviewPiece(text string) (piece, rest string) { return smtpPreviewPiece(text) }
