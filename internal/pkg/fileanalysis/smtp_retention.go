package fileanalysis

import (
	"bufio"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"

	"errors"
	"fmt"
	"github.com/endorses/lippycat/internal/pkg/events"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"strings"
	"unsafe"
)

// SMTPAttachmentBudget owns synchronous SMTP MIME work. Queued events and the
// extraction index/disk store have independent custody. Implementations must not
// call back into the parser from these methods.
type SMTPAttachmentBudget interface {
	ReserveSMTPAttachment(bytes uint64, kind string) bool
	ReleaseSMTPAttachment(bytes uint64)
}

var ErrSMTPAttachmentRetention = errors.New("SMTP attachment reservation refused")

type smtpMIMECost struct {
	bytes uint64
	valid bool
}

func newSMTPCost() smtpMIMECost { return smtpMIMECost{valid: true} }
func (c *smtpMIMECost) add(count, size uint64) {
	if !c.valid || (size != 0 && count > (math.MaxUint64-c.bytes)/size) {
		c.valid = false
		return
	}
	c.bytes += count * size
}
func smtpReserve(b SMTPAttachmentBudget, c smtpMIMECost, kind string) bool {
	if !c.valid {
		if b != nil {
			if b.ReserveSMTPAttachment(math.MaxUint64, kind) {
				b.ReleaseSMTPAttachment(math.MaxUint64)
			}
		}
		return false
	}
	return b == nil || b.ReserveSMTPAttachment(c.bytes, kind)
}
func smtpRelease(b SMTPAttachmentBudget, n uint64) {
	if b != nil {
		b.ReleaseSMTPAttachment(n)
	}
}

// mediaTypeScratch follows mime.ParseMediaType: lowercase text (4*n), quoted
// builders with growth overlap (5*n), RFC2231 stitched builders (5*n), percent
// decoding byte/string overlap (2*n), and formatted continuation keys (4*n).
// Every parameter consumes a semicolon. Params, continuation and piece maps
// have at most three entries per parameter. Each table admits two generations
// plus a spare slot; each continuation's map handle is included. This is logical
// descriptor/text custody, not an allocator or runtime map bookkeeping bound.
func mediaTypeScratch(text string) smtpMIMECost {
	return mediaTypeScratchShape(uint64(len(text)), uint64(strings.Count(text, ";")))
}

func mediaTypeScratchShape(n, p uint64) smtpMIMECost {
	c := newSMTPCost()
	c.add(n, 4+5+5+2+4)
	const slot = uint64(unsafe.Sizeof("")) * 2
	c.add(p, 6*slot)
	c.add(3, 2*slot)
	c.add(p, uint64(unsafe.Sizeof(map[string]string{})))
	c.add(3, uint64(unsafe.Sizeof(map[string]string{})))
	c.add(1, 512) // bounded fmt keys, builder/map/interface descriptors
	return c
}

// smtpHeaderShape scans without allocating and accepts a superset of the
// delimiter lines recognized by multipart.Reader (both LF and CRLF). Boundary
// looking text within a header is counted as header text, so malformed fields
// cannot shorten the reservation. Preamble/body false prefixes are not headers.
func smtpHeaderShape(body, boundary string) (bytes, lines, parameters, longest uint64) {
	inHeader := false
	var h, l, params uint64
	for len(body) > 0 {
		end := strings.IndexByte(body, '\n')
		if end < 0 {
			end = len(body) - 1
		}
		raw := body[:end+1]
		body = body[end+1:]
		line := strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
		longest = max(longest, uint64(len(raw)))
		if inHeader {
			h += uint64(len(raw))
			params += uint64(strings.Count(raw, ";"))
			if line == "" {
				bytes = max(bytes, h)
				lines = max(lines, l)
				parameters = max(parameters, params)
				inHeader = false
				h, l, params = 0, 0, 0
				continue
			}
			l++
			continue
		}
		if strings.HasPrefix(line, "--") && strings.HasPrefix(line[2:], boundary) && strings.Trim(line[2+len(boundary):], " \t") == "" {
			inHeader = true
		}
	}
	return max(bytes, h), max(lines, l), max(parameters, params), longest
}

func smtpMIMEWorkspace(body, boundary string) smtpMIMECost {
	h, fields, params, longest := smtpHeaderShape(body, boundary)
	c := newSMTPCost()
	// Reader's sticky/bufio input, two coexisting Parts (NextPart retains its old
	// currentPart until newPart succeeds), and each part's optional QP reader.
	c.add(1, uint64(unsafe.Sizeof(strings.Reader{}))+uint64(unsafe.Sizeof(multipart.Reader{}))+uint64(unsafe.Sizeof(bufio.Reader{}))+4096+2*uint64(unsafe.Sizeof(io.Reader(nil))))
	c.add(2, uint64(unsafe.Sizeof(multipart.Part{}))+uint64(unsafe.Sizeof(quotedprintable.Reader{}))+uint64(unsafe.Sizeof(bufio.Reader{}))+uint64(unsafe.Sizeof(textproto.Reader{}))+4096)
	c.add(3, uint64(len(boundary))+6) // boundary string/byte conversion coexistence
	c.add(1, 8192)                    // io.Discard.ReadFrom's drain buffer used by Part.Close
	// textproto line/fold buffers and growth coexistence (5*h), key/value copies
	// (2*h), and malformed-line quoted formatting/output coexistence (8*h).
	c.add(2*h, 5+2+8)
	// textproto's own map envelope is 400+200 per unique key. Repeated values may
	// also retain vector capacity (two generations plus one spare per field).
	c.add(2, 400)
	c.add(2*fields, 200+4*uint64(unsafe.Sizeof("")))
	// Disposition parsing is done by FileName and by our attachment predicate.
	// Raw header semicolons bound parameter count even with folded/RFC2231 text.
	per := mediaTypeScratchShape(h, params)
	if !per.valid {
		c.valid = false
	} else {
		c.add(2, per.bytes)
	}
	// NextPart may quote one non-header line. ReadSlice bounds such a line to
	// the fixed 4096-byte buffer before it reports ErrBufferFull.
	c.add(min(longest, 4096), 8)
	return c
}

// VisitSMTPAttachments validates the complete multipart structure before any
// callback. This preserves SMTPAttachments callers' ability to discard all
// results on a later malformed part. A second pass visits one attachment at a
// time, borrowing body without a []byte conversion. Observation backing is
// borrowed for the callback duration; a caller retaining it must take custody
// independently. Part.Close deliberately
// keeps its standard silent tail-drain behavior, including ignored QP tail
// errors beyond the existing max+1 attachment read.
func VisitSMTPAttachments(body, contentType string, max int64, budget SMTPAttachmentBudget, visit func(Observation) error) error {
	top := mediaTypeScratch(contentType)
	if !smtpReserve(budget, top, "decode") {
		return ErrSMTPAttachmentRetention
	}
	defer smtpRelease(budget, top.bytes)
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return fmtSMTPError("parse MIME content type", err)
	}
	boundary := params["boundary"]
	if boundary == "" {
		return errors.New("multipart boundary is missing")
	}
	workspace := smtpMIMEWorkspace(body, boundary)
	if !smtpReserve(budget, workspace, "decode") {
		return ErrSMTPAttachmentRetention
	}
	defer smtpRelease(budget, workspace.bytes)
	if err := walkSMTPAttachments(body, boundary, max, budget, nil); err != nil {
		return err
	}
	return walkSMTPAttachments(body, boundary, max, budget, visit)
}

func walkSMTPAttachments(body, boundary string, max int64, budget SMTPAttachmentBudget, visit func(Observation) error) error {
	r := multipart.NewReader(strings.NewReader(body), boundary)
	for {
		p, err := r.NextPart()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmtSMTPError("read MIME part", err)
		}
		name := p.FileName()
		disposition, _, _ := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
		if name == "" && !strings.EqualFold(disposition, "attachment") {
			if err := p.Close(); err != nil {
				return fmtSMTPError("close MIME part", err)
			}
			continue
		}
		if err := visitSMTPPart(p, name, max, len(body), budget, visit); err != nil {
			return err
		}
	}
}

func visitSMTPPart(p *multipart.Part, name string, max int64, input int, budget SMTPAttachmentBudget, visit func(Observation) error) error {
	// Quoted-printable decoding cannot expand input. Preserve max+1 truncation;
	// checked arithmetic also handles the public API's MaxInt64 caller.
	limit := input
	if max < 0 {
		limit = 0
	} else if max < int64(input) {
		limit = int(max) + 1
	}
	claim := newSMTPCost()
	claim.add(1, uint64(limit))
	claim.add(1, uint64(unsafe.Sizeof(Observation{})))
	if !smtpReserve(budget, claim, "buffer") {
		return ErrSMTPAttachmentRetention
	}
	defer smtpRelease(budget, claim.bytes)
	content := make([]byte, limit)
	n := 0
	for n < len(content) {
		read, err := p.Read(content[n:])
		n += read
		if err != nil {
			if err != io.EOF {
				return fmtSMTPError("read MIME attachment", err)
			}
			break
		}
		if read == 0 {
			return fmtSMTPError("read MIME attachment", io.ErrNoProgress)
		}
	}
	if closeErr := p.Close(); closeErr != nil {
		return fmtSMTPError("close MIME attachment", closeErr)
	}
	if visit == nil {
		return nil
	}
	return visit(Observation{Source: "SMTP", Filename: name, ContentType: p.Header.Get("Content-Type"), Content: content[:n], TotalBytes: uint64(n), Truncated: int64(n) > max})
}

func fmtSMTPError(operation string, err error) error { return fmt.Errorf("%s: %w", operation, err) }

// VisitSMTPAnalysis holds synchronous hash/sniff/extraction projection custody
// through the callback. SMTP's multipart decoder does not set ContentEncoding;
// general HTTP gzip decoding is deliberately outside this API. Input content
// and part headers remain owned by VisitSMTPAttachments while this runs.
func (a *Analyzer) VisitSMTPAnalysis(obs Observation, budget SMTPAttachmentBudget, visit func(events.FileMetadataEvent, *events.FileContentEvent) error) error {
	if obs.ContentEncoding != "" {
		return errors.New("SMTP retained analysis requires decoded content")
	}
	claim := mediaTypeScratch(obs.ContentType)
	// Three one-shot digest arrays, and byte/string hex coexistence for each.
	claim.add(1, 5*(md5.Size+sha1.Size+sha256.Size))
	claim.add(1, uint64(unsafe.Sizeof(events.FileMetadataEvent{}))+uint64(unsafe.Sizeof(events.FileContentEvent{}))+3*uint64(unsafe.Sizeof("")))
	// FUID output is F + 12 hex prefix + 16 hex sequence. Include bounded fmt
	// backing and MIME sniff's at-most-512-byte signature/string work.
	claim.add(1, 2*(1+12+16)+512+128)
	if a.cfg.Extract {
		path := uint64(len(a.cfg.Directory)) + 1 + 21
		// content-ID uppercasing/concatenation and filepath.Join old/new strings.
		claim.add(1, 2*20+21+2*uint64(unsafe.Sizeof("")))
		claim.add(3, path)
		size := int64(len(obs.Content))
		if size > a.cfg.MaxFileSize {
			size = a.cfg.MaxFileSize
		}
		claim.add(1, uint64(size))
	}
	if !smtpReserve(budget, claim, "decode") {
		return ErrSMTPAttachmentRetention
	}
	defer smtpRelease(budget, claim.bytes)
	event, content, err := a.Analyze(obs)
	if err != nil {
		return err
	}
	if visit == nil {
		return nil
	}
	return visit(event, content)
}
