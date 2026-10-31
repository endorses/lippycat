//go:build cli || hunter || processor || tap || tui || all

package http

import (
	"bytes"
	"fmt"

	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// HTTP methods (RFC 7231 + common extensions)
var validMethods = map[string]bool{
	"GET":     true,
	"HEAD":    true,
	"POST":    true,
	"PUT":     true,
	"DELETE":  true,
	"CONNECT": true,
	"OPTIONS": true,
	"TRACE":   true,
	"PATCH":   true,
}

// Common HTTP status reasons
var statusReasons = map[int]string{
	100: "Continue",
	101: "Switching Protocols",
	200: "OK",
	201: "Created",
	202: "Accepted",
	204: "No Content",
	206: "Partial Content",
	301: "Moved Permanently",
	302: "Found",
	303: "See Other",
	304: "Not Modified",
	307: "Temporary Redirect",
	308: "Permanent Redirect",
	400: "Bad Request",
	401: "Unauthorized",
	403: "Forbidden",
	404: "Not Found",
	405: "Method Not Allowed",
	408: "Request Timeout",
	429: "Too Many Requests",
	500: "Internal Server Error",
	502: "Bad Gateway",
	503: "Service Unavailable",
	504: "Gateway Timeout",
}

// Parser parses HTTP requests and responses.
type Parser struct {
	config *ParserConfig
}

// ParserConfig controls opt-in packet-local body previews. Framing validation
// still applies when previews are disabled.
type ParserConfig struct {
	CaptureBody bool
	MaxBodySize int
}

// NewParserWithConfig creates a parser with explicitly bounded body capture.
func NewParserWithConfig(config ParserConfig) *Parser {
	if config.MaxBodySize <= 0 {
		config.MaxBodySize = DefaultMaxHeaderBytes
	}
	return &Parser{config: &config}
}

// NewParser creates a new HTTP parser.
func NewParser() *Parser {
	return &Parser{}
}

// Parse extracts HTTP metadata from a packet.
// Returns nil if the packet is not an HTTP request or response.
func (p *Parser) Parse(packet gopacket.Packet) *types.HTTPMetadata {
	tcpLayer := packet.Layer(layers.LayerTypeTCP)
	if tcpLayer == nil {
		return nil
	}

	tcp, ok := tcpLayer.(*layers.TCP)
	if !ok || len(tcp.Payload) < 10 {
		return nil
	}

	return p.ParsePayload(tcp.Payload)
}

// ParsePayload publishes fields only after the complete header section is valid.
// Stream callers use ParseHead and retain framing/provenance until body completion.
func (p *Parser) ParsePayload(payload []byte) *types.HTTPMetadata {
	head, complete, err := ParseHead(payload, DefaultMaxHeaderBytes)
	if err != nil || !complete {
		return nil
	}
	metadata := head.Metadata
	// Legacy callers retain response previews. Configured callers explicitly opt
	// in to both request and response previews.
	captureBody, maxPreview := true, DefaultMaxHeaderBytes
	if p.config != nil {
		captureBody, maxPreview = p.config.CaptureBody, p.config.MaxBodySize
	} else if !metadata.IsServer {
		captureBody = false
	}
	if !captureBody {
		maxPreview = 0
	}
	body := payload[head.Bytes:]
	switch plan := head.Plan(""); plan.Kind {
	case BodyNone, BodyTunnel:
		return metadata
	case BodyFixed:
		if plan.Length < int64(len(body)) {
			body = body[:int(plan.Length)]
		}
		metadata.BodyTruncated = int64(len(body)) < plan.Length
	case BodyChunked:
		_, decoded, bodySize, complete, err := DecodeChunkedPreview(payload, head.Bytes, DefaultMaxHeaderBytes, maxPreview)
		if err != nil {
			return nil
		}
		if !complete {
			return metadata
		}
		metadata.BodySize = bodySize
		metadata.BodyTruncated = captureBody && bodySize > len(decoded)
		metadata.BodyPreview = string(decoded)
		return metadata
	case BodyUntilEOF:
		// Packet-local input cannot establish the connection's closing delimiter.
		metadata.BodyTruncated = true
	}
	metadata.BodySize = len(body)
	if len(body) > maxPreview {
		body = body[:maxPreview]
		metadata.BodyTruncated = captureBody || metadata.BodyTruncated
	}
	metadata.BodyPreview = string(body)
	return metadata
}

// RecognizesPayload is a start-line framing hint, not selectable header evidence.
// The ordered stream path validates the entire header section separately.
func (p *Parser) RecognizesPayload(payload []byte) bool {
	if len(payload) < 10 {
		return false
	}
	index := bytes.IndexByte(payload, '\n')
	if index <= 0 || index+1 > DefaultMaxHeaderBytes || payload[index-1] != '\r' {
		return false
	}
	_, err := parseHeadStart(payload[:index-1])
	return err == nil
}

// FormatInfo returns a formatted info string for display.
func (p *Parser) FormatInfo(metadata *types.HTTPMetadata) string {
	if metadata.Type == "request" {
		info := fmt.Sprintf("%s %s", metadata.Method, metadata.Path)
		if metadata.Host != "" {
			info = fmt.Sprintf("%s %s%s", metadata.Method, metadata.Host, metadata.Path)
		}
		return info
	}

	// Response
	return fmt.Sprintf("%d %s", metadata.StatusCode, metadata.StatusReason)
}

// HTTPMetadata is an alias for convenience in this package.
type HTTPMetadata = types.HTTPMetadata

// IsHTTPRequest returns true if the metadata represents a request.
func IsHTTPRequest(metadata *types.HTTPMetadata) bool {
	return metadata.Type == "request"
}

// IsHTTPResponse returns true if the metadata represents a response.
func IsHTTPResponse(metadata *types.HTTPMetadata) bool {
	return metadata.Type == "response"
}
