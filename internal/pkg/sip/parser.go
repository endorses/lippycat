// Package sip provides output-neutral, stateless SIP message parsing.
package sip

import (
	"bytes"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

const MaxMessageSize = 64 * 1024

var (
	ErrNotSIP                 = errors.New("not a SIP message")
	ErrMalformedContentLength = errors.New("malformed SIP Content-Length")
)

// RequestMethods lists standard methods for protocol signatures. SIP parsing
// and framing also accept extension methods with the RFC 3261 token syntax.
var RequestMethods = [...]string{
	"INVITE", "ACK", "BYE", "CANCEL", "REGISTER", "OPTIONS", "PRACK",
	"SUBSCRIBE", "NOTIFY", "PUBLISH", "INFO", "REFER", "MESSAGE", "UPDATE",
}

// CompactHeaders contains the RFC 3261 compact forms plus compact forms defined
// by the SIP extension RFCs used by lippycat.
var CompactHeaders = map[string]string{
	"a": "accept-contact", "b": "referred-by", "c": "content-type",
	"d": "request-disposition", "e": "content-encoding", "f": "from",
	"i": "call-id", "j": "reject-contact", "k": "supported",
	"l": "content-length", "m": "contact", "n": "identity-info",
	"o": "event", "r": "refer-to", "s": "subject", "t": "to",
	"u": "allow-events", "v": "via", "x": "session-expires", "y": "identity",
}

type ParseOptions struct {
	Timestamp                   time.Time
	SourceIP, DestinationIP     string
	SourcePort, DestinationPort uint16
}

func OptionsForEndpoints(timestamp time.Time, source, destination string) ParseOptions {
	opts := ParseOptions{Timestamp: timestamp}
	if host, port, err := net.SplitHostPort(source); err == nil {
		opts.SourceIP = host
		if value, parseErr := strconv.ParseUint(port, 10, 16); parseErr == nil {
			opts.SourcePort = uint16(value)
		}
	}
	if host, port, err := net.SplitHostPort(destination); err == nil {
		opts.DestinationIP = host
		if value, parseErr := strconv.ParseUint(port, 10, 16); parseErr == nil {
			opts.DestinationPort = uint16(value)
		}
	}
	return opts
}

// SIPEvent is the normalized interpretation of exactly one SIP message.
type SIPEvent struct {
	Timestamp                                          time.Time
	StartLine, Method, RequestURI, CSeqMethod          string
	CSeqNumber                                         uint64
	ViaBranch                                          string
	ViaTopBranch                                       string
	ViaChain                                           ViaChain
	ResponseCode                                       int
	CallID, From, To, FromUser, ToUser, FromURI, ToURI string
	FromTag, ToTag, PAssertedIdentity, ContentType     string
	Headers                                            map[string]string
	DuplicateReliableHeaders                           ReliableHeaderDuplicates
	ReliableHeaderEvidence                             ReliableHeaderEvidence
	Body                                               []byte
	SDP                                                []byte
	SourceIP, DestinationIP                            string
	SourcePort, DestinationPort                        uint16
}

// Event is retained as the short spelling for consumers.
type Event = SIPEvent

// IsRequestMethod accepts standard and extension methods (RFC 3261 section
// 25.1: Method = ... / extension-method; extension-method = token).
func IsRequestMethod(method string) bool {
	if method == "" {
		return false
	}
	for _, c := range []byte(method) {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-.!%*_+`'~", rune(c)) {
			continue
		}
		return false
	}
	return true
}

func IsStartLine(line string) bool {
	line = strings.TrimRight(line, "\x00\r\n")
	if strings.HasPrefix(line, "SIP/2.0 ") {
		return true
	}
	fields := strings.Fields(line)
	return len(fields) == 3 && IsRequestMethod(fields[0]) && fields[2] == "SIP/2.0"
}

func Parse(data []byte, opts ParseOptions) (SIPEvent, error) {
	var ev SIPEvent
	truncated := len(data) > MaxMessageSize
	if truncated {
		data = data[:MaxMessageSize]
	}
	headerEnd, sepLen := bytes.Index(data, []byte("\r\n\r\n")), 4
	if headerEnd < 0 {
		headerEnd, sepLen = bytes.Index(data, []byte("\n\n")), 2
	}
	if headerEnd < 0 {
		headerEnd, sepLen = len(data), 0
	}
	lines := bytes.Split(data[:headerEnd], []byte("\n"))
	if len(lines) == 0 {
		return ev, ErrNotSIP
	}
	ev.StartLine = strings.TrimSpace(string(lines[0]))
	if !IsStartLine(ev.StartLine) {
		return ev, ErrNotSIP
	}
	fields := strings.Fields(ev.StartLine)
	if fields[0] == "SIP/2.0" {
		if len(fields) < 2 || len(fields[1]) != 3 {
			return ev, ErrNotSIP
		}
		code, err := strconv.Atoi(fields[1])
		if err != nil || code < 100 || code > 699 {
			return ev, ErrNotSIP
		}
		ev.Method, ev.ResponseCode = "RESPONSE", code
	} else {
		ev.Method, ev.RequestURI = fields[0], fields[1]
	}
	ev.Headers = make(map[string]string)
	var contentLengths []string
	var previousHeader string
	var reliableEvidence reliableEvidenceAccumulator
	var viaEvidence viaChainAccumulator
	var topVia string
	finishHeader := func() {
		if previousHeader == "" {
			return
		}
		value := ev.Headers[previousHeader]
		reliableEvidence.observe(previousHeader, value)
		if previousHeader == "via" && sepLen != 0 && !truncated {
			viaEvidence.observe(value)
		}
	}
	for _, raw := range lines[1:] {
		raw = bytes.TrimSuffix(raw, []byte("\r"))
		if len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t') {
			if previousHeader != "" {
				continuation := strings.TrimSpace(string(raw))
				if continuation != "" {
					ev.Headers[previousHeader] += " " + continuation
					if previousHeader == "content-length" {
						contentLengths[len(contentLengths)-1] = ev.Headers[previousHeader]
					}
				}
			}
			continue
		}
		finishHeader()
		previousHeader = ""
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			previousHeader = ""
			continue
		}
		name := strings.ToLower(strings.TrimSpace(string(line[:colon])))
		if full, ok := CompactHeaders[name]; ok {
			name = full
		}
		value := strings.TrimSpace(string(line[colon+1:]))
		previousHeader = name
		if name == "content-length" {
			contentLengths = append(contentLengths, value)
		}
		if name == "via" && topVia == "" {
			topVia = value
		}
		// Keep last-line singleton values for ordinary consumers. Duplicate
		// linkage is recorded separately so reliable matching cannot mistake
		// the surviving value for unambiguous proof.
		if previous, exists := ev.Headers[name]; exists {
			switch name {
			case "require":
				ev.Headers[name] = previous + ", " + value
				continue
			case "cseq":
				ev.DuplicateReliableHeaders.CSeq = true
			case "rseq":
				ev.DuplicateReliableHeaders.RSeq = true
			case "rack":
				ev.DuplicateReliableHeaders.RAck = true
			}
		}
		ev.Headers[name] = value
	}
	finishHeader()
	ev.ReliableHeaderEvidence = reliableEvidence.result()
	bodyStart := headerEnd + sepLen
	if bodyStart < len(data) {
		ev.Body = append([]byte(nil), data[bodyStart:]...)
	}
	if len(contentLengths) > 0 {
		value := strings.TrimSpace(contentLengths[0])
		for _, duplicate := range contentLengths[1:] {
			if strings.TrimSpace(duplicate) != value {
				return SIPEvent{}, ErrMalformedContentLength
			}
		}
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 || n > MaxMessageSize {
			return SIPEvent{}, ErrMalformedContentLength
		}
		if len(ev.Body) < n {
			return SIPEvent{}, ErrMalformedContentLength
		}
		ev.Body = ev.Body[:n]
	}
	ev.Timestamp, ev.SourceIP, ev.DestinationIP = opts.Timestamp, opts.SourceIP, opts.DestinationIP
	ev.SourcePort, ev.DestinationPort = opts.SourcePort, opts.DestinationPort
	ev.CallID, ev.From, ev.To = ev.Headers["call-id"], ev.Headers["from"], ev.Headers["to"]
	ev.FromURI, ev.ToURI = URI(ev.From), URI(ev.To)
	ev.FromUser, ev.ToUser = User(ev.FromURI), User(ev.ToURI)
	ev.FromTag, ev.ToTag = Tag(ev.From), Tag(ev.To)
	ev.PAssertedIdentity, ev.ContentType = ev.Headers["p-asserted-identity"], ev.Headers["content-type"]
	mediaType := ev.ContentType
	if semicolon := strings.IndexByte(mediaType, ';'); semicolon >= 0 {
		mediaType = mediaType[:semicolon]
	}
	if strings.EqualFold(strings.TrimSpace(mediaType), "application/sdp") {
		ev.SDP = append([]byte(nil), ev.Body...)
	}
	cseq := strings.Fields(ev.Headers["cseq"])
	if len(cseq) >= 2 {
		ev.CSeqNumber, _ = strconv.ParseUint(cseq[0], 10, 64)
		ev.CSeqMethod = strings.ToUpper(cseq[1])
	}
	for _, parameter := range strings.Split(topVia, ";")[1:] {
		key, value, ok := strings.Cut(strings.TrimSpace(parameter), "=")
		if ok && strings.EqualFold(key, "branch") {
			ev.ViaBranch = strings.Trim(value, "\" ")
			break
		}
	}
	if chain, branch := viaEvidence.result(); branch != "" {
		// Keep the first Via of a validated chain separate from legacy
		// single-line extraction, which existing peers use for matching.
		ev.ViaChain, ev.ViaTopBranch = chain, ev.ViaBranch
		if branch != ev.ViaBranch {
			ev.ViaTopBranch = strings.Clone(branch)
		}
	}
	return ev, nil
}

// MediaPorts extracts a bounded set of RTP media ports advertised by SDP.
// Invalid and disabled (port zero) media descriptions are ignored.
func MediaPorts(sdp []byte) []uint32 {
	var ports []uint32
	for _, line := range bytes.Split(sdp, []byte{'\n'}) {
		line = bytes.TrimSpace(line)
		if !bytes.HasPrefix(line, []byte("m=")) {
			continue
		}
		fields := bytes.Fields(line[2:])
		if len(fields) < 2 {
			continue
		}
		portText := string(fields[1])
		if slash := strings.IndexByte(portText, '/'); slash >= 0 {
			portText = portText[:slash]
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 {
			continue
		}
		ports = append(ports, uint32(port))
		if len(ports) == 16 {
			break
		}
	}
	return ports
}

func URI(header string) string {
	if left := strings.IndexByte(header, '<'); left >= 0 {
		if right := strings.IndexByte(header[left+1:], '>'); right >= 0 {
			return header[left+1 : left+1+right]
		}
	}
	lower := strings.ToLower(header)
	start := strings.Index(lower, "sip:")
	if start < 0 {
		start = strings.Index(lower, "sips:")
	}
	if start < 0 {
		return ""
	}
	end := len(header)
	for i, r := range header[start:] {
		if r == ';' || r == ' ' || r == '\r' || r == '\n' || r == '>' {
			end = start + i
			break
		}
	}
	return header[start:end]
}

func User(uri string) string {
	lower := strings.ToLower(uri)
	start := 0
	if strings.HasPrefix(lower, "sips:") {
		start = 5
	} else if strings.HasPrefix(lower, "sip:") {
		start = 4
	} else {
		return ""
	}
	if at := strings.IndexByte(uri[start:], '@'); at >= 0 {
		return uri[start : start+at]
	}
	return ""
}

func Tag(header string) string {
	for _, parameter := range strings.Split(header, ";")[1:] {
		name, value, found := strings.Cut(strings.TrimSpace(parameter), "=")
		if !found || !strings.EqualFold(strings.TrimSpace(name), "tag") {
			continue
		}
		value = strings.TrimSpace(value)
		if end := strings.IndexAny(value, " >\r\n"); end >= 0 {
			value = value[:end]
		}
		return value
	}
	return ""
}

func CSeqMethod(value string) string {
	fields := strings.Fields(value)
	if len(fields) < 2 {
		return ""
	}
	return strings.ToUpper(fields[1])
}
