//go:build cli || hunter || processor || tap || tui || all

package http

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"github.com/endorses/lippycat/internal/pkg/types"
)

// DefaultMaxHeaderBytes is the existing HTTP metadata envelope, independent of
// a streamed body's preview limit.
const DefaultMaxHeaderBytes = 1 << 20

// Head contains metadata only after the entire header section is validated.
// Bytes includes the start line, all headers, and the terminating empty line.
type Head struct {
	Metadata         *types.HTTPMetadata
	Bytes            int
	HasContentLength bool
	Chunked          bool
}

type BodyKind uint8

const (
	BodyNone BodyKind = iota
	BodyFixed
	BodyChunked
	BodyUntilEOF
	BodyTunnel
)

type BodyPlan struct {
	Kind   BodyKind
	Length int64
}

// Plan applies response semantics before message length fields. The captured
// request method must be supplied by connection-owned correlation, not a filter.
func (h *Head) Plan(requestMethod string) BodyPlan {
	if h == nil || h.Metadata == nil {
		return BodyPlan{Kind: BodyNone}
	}
	m := h.Metadata
	if m.IsServer {
		if m.StatusCode == 101 || requestMethod == "CONNECT" && m.StatusCode >= 200 && m.StatusCode < 300 {
			return BodyPlan{Kind: BodyTunnel}
		}
		if requestMethod == "HEAD" || m.StatusCode < 200 || m.StatusCode == 204 || m.StatusCode == 304 {
			return BodyPlan{Kind: BodyNone}
		}
	}
	if h.Chunked {
		return BodyPlan{Kind: BodyChunked}
	}
	if h.HasContentLength {
		return BodyPlan{Kind: BodyFixed, Length: m.ContentLength}
	}
	if m.IsServer {
		return BodyPlan{Kind: BodyUntilEOF}
	}
	return BodyPlan{Kind: BodyNone}
}

// ParseHead distinguishes incomplete input from invalid framing. No partial
// metadata escapes if a later header is malformed or ambiguous.
func ParseHead(payload []byte, maxHeaderBytes int) (*Head, bool, error) {
	if maxHeaderBytes <= 0 {
		maxHeaderBytes = DefaultMaxHeaderBytes
	}
	end := bytes.Index(payload, []byte("\r\n\r\n"))
	if end < 0 {
		if len(payload) >= maxHeaderBytes {
			return nil, false, fmt.Errorf("HTTP header byte limit exceeded")
		}
		// A bare LF cannot become CRLF by receiving more bytes.
		for i, b := range payload {
			if b == '\n' && (i == 0 || payload[i-1] != '\r') {
				return nil, false, fmt.Errorf("invalid HTTP line ending")
			}
			if b == '\r' && i+1 < len(payload) && payload[i+1] != '\n' {
				return nil, false, fmt.Errorf("invalid HTTP line ending")
			}
		}
		return nil, false, nil
	}
	headerEnd := end + 4
	if headerEnd > maxHeaderBytes {
		return nil, true, fmt.Errorf("HTTP header byte limit exceeded")
	}
	// Check count before splitting: a bounded byte vector can still contain
	// many tiny fields and must not allocate an unbounded descriptor array.
	if bytes.Count(payload[:end], []byte("\r\n")) > 100 {
		return nil, true, fmt.Errorf("HTTP header count exceeded")
	}
	lines := bytes.Split(payload[:end], []byte("\r\n"))
	m, err := parseHeadStart(lines[0])
	if err != nil {
		return nil, true, err
	}
	h := &Head{Metadata: m, Bytes: headerEnd}
	var transferValues []string
	for _, line := range lines[1:] {
		name, value, err := parseFieldLine(line)
		if err != nil {
			return nil, true, err
		}
		switch name {
		case "content-length":
			lengthValues := value
			for {
				item, remaining, more := strings.Cut(lengthValues, ",")
				item = strings.Trim(item, " \t")
				if item == "" {
					return nil, true, fmt.Errorf("invalid HTTP Content-Length")
				}
				for i := range len(item) {
					if item[i] < '0' || item[i] > '9' {
						return nil, true, fmt.Errorf("invalid HTTP Content-Length")
					}
				}
				length, err := strconv.ParseUint(item, 10, 63)
				if err != nil {
					return nil, true, fmt.Errorf("invalid HTTP Content-Length")
				}
				if h.HasContentLength && m.ContentLength != int64(length) {
					return nil, true, fmt.Errorf("conflicting HTTP Content-Length")
				}
				m.ContentLength, h.HasContentLength = int64(length), true
				if !more {
					break
				}
				lengthValues = remaining
			}
		case "transfer-encoding":
			transferValues = append(transferValues, value)
		case "host":
			if _, exists := m.Headers[name]; exists || !validHostField(value) {
				return nil, true, fmt.Errorf("ambiguous HTTP Host")
			}
			m.Host = value
		}
		if old, exists := m.Headers[name]; exists {
			m.Headers[name] = old + ", " + value
		} else {
			m.Headers[name] = value
		}
	}
	if len(transferValues) != 0 {
		if h.HasContentLength {
			return nil, true, fmt.Errorf("HTTP Transfer-Encoding conflicts with Content-Length")
		}
		if len(transferValues) != 1 || !strings.EqualFold(strings.Trim(transferValues[0], " \t"), "chunked") {
			return nil, true, fmt.Errorf("unsupported or ambiguous HTTP Transfer-Encoding")
		}
		h.Chunked = true
	}
	// Project fields only after every occurrence has passed validation.
	m.Server = m.Headers["server"]
	m.ContentType = m.Headers["content-type"]
	m.UserAgent = m.Headers["user-agent"]
	_, m.HasAuth = m.Headers["authorization"]
	return h, true, nil
}

func parseHeadStart(line []byte) (*types.HTTPMetadata, error) {
	text := string(line)
	if strings.HasPrefix(text, "HTTP/") {
		parts := strings.SplitN(text, " ", 3)
		if len(parts) != 3 || !supportedHTTPVersion(parts[0]) || len(parts[1]) != 3 {
			return nil, fmt.Errorf("invalid HTTP status line")
		}
		for _, b := range []byte(parts[1]) {
			if b < '0' || b > '9' {
				return nil, fmt.Errorf("invalid HTTP status code")
			}
		}
		status, err := strconv.Atoi(parts[1])
		if err != nil {
			return nil, fmt.Errorf("invalid HTTP status code: %w", err)
		}
		if status < 100 || status > 599 {
			return nil, fmt.Errorf("invalid HTTP status code")
		}
		reason := ""
		if len(parts) == 3 {
			reason = parts[2]
			if !validFieldValue(reason) {
				return nil, fmt.Errorf("invalid HTTP status reason")
			}
		}
		return &types.HTTPMetadata{Type: "response", IsServer: true, Version: parts[0], StatusCode: status, StatusReason: reason, Headers: make(map[string]string)}, nil
	}
	parts := strings.SplitN(text, " ", 4)
	if len(parts) != 3 || !validMethods[parts[0]] || parts[1] == "" || !supportedHTTPVersion(parts[2]) {
		return nil, fmt.Errorf("invalid HTTP request line")
	}
	for _, b := range []byte(parts[1]) {
		if b <= 0x20 || b == 0x7f {
			return nil, fmt.Errorf("invalid HTTP request target")
		}
	}
	path, query, _ := strings.Cut(parts[1], "?")
	return &types.HTTPMetadata{Type: "request", Method: parts[0], Path: path, QueryString: query, Version: parts[2], Headers: make(map[string]string)}, nil
}
func supportedHTTPVersion(version string) bool { return version == "HTTP/1.0" || version == "HTTP/1.1" }
func parseFieldLine(line []byte) (string, string, error) {
	colon := bytes.IndexByte(line, ':')
	if colon <= 0 {
		return "", "", fmt.Errorf("invalid HTTP header field")
	}
	for _, b := range line[:colon] {
		if !httpTokenByte(b) {
			return "", "", fmt.Errorf("invalid HTTP header name")
		}
	}
	value := strings.Trim(string(line[colon+1:]), " \t")
	if !validFieldValue(value) {
		return "", "", fmt.Errorf("invalid HTTP header value")
	}
	return strings.ToLower(string(line[:colon])), value, nil
}
func validFieldValue(value string) bool {
	for i := range len(value) {
		b := value[i]
		if b == 0x7f || b < 0x20 && b != '\t' {
			return false
		}
	}
	return true
}
func httpTokenByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", rune(b))
}
func validHostField(value string) bool {
	if value == "" {
		return false
	}
	for i := range len(value) {
		if value[i] <= 0x20 || strings.ContainsRune(",@/\\?#", rune(value[i])) {
			return false
		}
	}
	return true
}
