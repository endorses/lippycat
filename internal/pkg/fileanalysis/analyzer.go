// Package fileanalysis performs bounded, content-aware file observation.
package fileanalysis

import (
	"bytes"
	"compress/gzip"
	"crypto/md5" // #nosec G501 -- compatibility hashes are intentionally emitted alongside SHA-256.
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- compatibility hashes are intentionally emitted alongside SHA-256.
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/endorses/lippycat/internal/pkg/events"
)

type Config struct {
	MaxFileSize, MaxTotalSize int64
	Extract                   bool
	Directory                 string
}

type Observation struct {
	Envelope                                       events.Envelope
	Source, Filename, ContentType, ContentEncoding string
	Content                                        []byte
	TotalBytes                                     uint64
	Truncated                                      bool
	IsOrigin                                       bool
}

type Analyzer struct {
	cfg               Config
	total             atomic.Int64
	sequence          atomic.Uint64
	observationPrefix string
	mu                sync.Mutex
	seen              map[string]string
}

func New(cfg Config) (*Analyzer, error) {
	if cfg.MaxFileSize <= 0 {
		cfg.MaxFileSize = 10 << 20
	}
	if cfg.MaxTotalSize <= 0 {
		cfg.MaxTotalSize = 100 << 20
	}
	if cfg.Extract && cfg.Directory == "" {
		return nil, fmt.Errorf("file extraction directory is required")
	}
	if cfg.Extract {
		if err := os.MkdirAll(cfg.Directory, 0o750); err != nil {
			return nil, fmt.Errorf("create extraction directory: %w", err)
		}
	}
	var prefix [6]byte
	if _, err := rand.Read(prefix[:]); err != nil {
		return nil, fmt.Errorf("generate file observation ID prefix: %w", err)
	}
	return &Analyzer{
		cfg:               cfg,
		observationPrefix: strings.ToUpper(hex.EncodeToString(prefix[:])),
		seen:              make(map[string]string),
	}, nil
}

// Analyze hashes at most MaxFileSize bytes and emits metadata unconditionally.
// Content is returned only when extraction was explicitly enabled.
func (a *Analyzer) Analyze(obs Observation) (events.FileMetadataEvent, *events.FileContentEvent, error) {
	content, decodeErr := decodeContent(obs.Content, obs.ContentEncoding, a.cfg.MaxFileSize+1)
	if decodeErr != nil {
		content = obs.Content
	}
	total := obs.TotalBytes
	if total == 0 {
		total = uint64(len(content))
	}
	overflow := uint64(0)
	if int64(len(content)) > a.cfg.MaxFileSize {
		overflow = uint64(int64(len(content)) - a.cfg.MaxFileSize)
		content = content[:a.cfg.MaxFileSize]
	}
	// Content is already materialized; one-shot sums avoid transient hash
	// interfaces and MultiWriter backing without changing compatibility hashes.
	md5Sum, sha1Sum, sha256Sum := md5.Sum(content), sha1.Sum(content), sha256.Sum256(content) // #nosec G401 -- compatibility identifiers.
	sha256Text := hex.EncodeToString(sha256Sum[:])
	fuid := a.fileID()
	mimeType := sniffMIME(content, obs.ContentType)
	ev := events.NewFileMetadataEvent(obs.Envelope)
	ev.FileID, ev.Source, ev.MIMEType, ev.Filename = fuid, obs.Source, mimeType, filepath.Base(obs.Filename)
	ev.Analyzers = []string{"MD5", "SHA1", "SHA256"}
	ev.IsOrigin, ev.SeenBytes, ev.TotalBytes, ev.OverflowBytes = obs.IsOrigin, uint64(len(content)), total, overflow
	ev.MissingBytes = total - min(total, uint64(len(content)))
	ev.MD5, ev.SHA1, ev.SHA256 = hex.EncodeToString(md5Sum[:]), hex.EncodeToString(sha1Sum[:]), sha256Text
	ev.TimedOut = obs.Truncated
	ev.HashComplete = !obs.Truncated && ev.MissingBytes == 0 && ev.OverflowBytes == 0 && decodeErr == nil
	var contentEvent *events.FileContentEvent
	if a.cfg.Extract {
		path, extracted, err := a.extract(sha256Text, content)
		if err != nil {
			return ev, nil, err
		}
		ev.ExtractedPath = path
		if extracted {
			ce := events.NewFileContentEvent(obs.Envelope)
			ce.FileID, ce.MIMEType, ce.Filename = fuid, mimeType, ev.Filename
			if len(content) != 0 {
				ce.Content = make([]byte, len(content))
				copy(ce.Content, content)
			}
			contentEvent = &ce
		}
	}
	return ev, contentEvent, nil
}

// fileID returns an identifier for this observation, rather than for its
// content. Zeek FUIDs identify file observations, so equal content seen on two
// connections must still receive different IDs.
func (a *Analyzer) fileID() string {
	sequence := a.sequence.Add(1)
	return fmt.Sprintf("F%s%016X", a.observationPrefix, sequence)
}

// extract stores one copy of identical content and returns its path to every
// observation. Serialization prevents concurrent observations from both
// reserving quota or racing to create the same artifact.
func (a *Analyzer) extract(sum string, content []byte) (path string, extracted bool, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if path := a.seen[sum]; path != "" {
		return path, false, nil
	}
	if !a.reserve(int64(len(content))) {
		return "", false, nil
	}
	contentID := "F" + strings.ToUpper(sum[:20])
	path = filepath.Join(a.cfg.Directory, contentID)
	if err := os.WriteFile(path, content, 0o640); err != nil {
		a.total.Add(-int64(len(content)))
		return "", false, fmt.Errorf("extract file: %w", err)
	}
	a.seen[sum] = path
	return path, true, nil
}
func (a *Analyzer) reserve(n int64) bool {
	for {
		old := a.total.Load()
		if n > a.cfg.MaxTotalSize-old {
			return false
		}
		if a.total.CompareAndSwap(old, old+n) {
			return true
		}
	}
}
func decodeContent(content []byte, encoding string, limit int64) ([]byte, error) {
	if !strings.Contains(strings.ToLower(encoding), "gzip") {
		return content, nil
	}
	r, err := gzip.NewReader(bytes.NewReader(content))
	if err != nil {
		return nil, fmt.Errorf("open gzip body: %w", err)
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return nil, fmt.Errorf("decode gzip body: %w", err)
	}
	return b, nil
}
func sniffMIME(content []byte, declared string) string {
	detected := http.DetectContentType(content)
	if detected != "application/octet-stream" || declared == "" {
		return detected
	}
	if mt, _, err := mime.ParseMediaType(declared); err == nil {
		return mt
	}
	return detected
}

// SMTPAttachments walks a bounded MIME message and returns decoded attachments.
func SMTPAttachments(body []byte, contentType string, max int64) ([]Observation, error) {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, fmt.Errorf("parse MIME content type: %w", err)
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, fmt.Errorf("multipart boundary is missing")
	}
	r := multipart.NewReader(bytes.NewReader(body), boundary)
	var out []Observation
	for {
		p, err := r.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, fmt.Errorf("read MIME part: %w", err)
		}
		name := p.FileName()
		disposition, _, _ := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
		if name == "" && !strings.EqualFold(disposition, "attachment") {
			p.Close()
			continue
		}
		b, readErr := io.ReadAll(io.LimitReader(p, max+1))
		closeErr := p.Close()
		if readErr != nil {
			return out, fmt.Errorf("read MIME attachment: %w", readErr)
		}
		if closeErr != nil {
			return out, fmt.Errorf("close MIME attachment: %w", closeErr)
		}
		out = append(out, Observation{Source: "SMTP", Filename: name, ContentType: p.Header.Get("Content-Type"), Content: b, TotalBytes: uint64(len(b)), Truncated: int64(len(b)) > max})
	}
	return out, nil
}
