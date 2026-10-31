//go:build cli || hunter || processor || tap || tui || all

package http

import (
	"bytes"
	"fmt"
	"strconv"
)

// ParseChunkSize validates one complete CRLF-terminated chunk-size line,
// including its extension grammar. A size must fit both uint64 and Go's int.
func ParseChunkSize(line []byte) (uint64, error) {
	if len(line) < 3 || !bytes.HasSuffix(line, []byte("\r\n")) {
		return 0, fmt.Errorf("invalid HTTP chunk size line ending")
	}
	data := line[:len(line)-2]
	pos := 0
	for pos < len(data) && hexByte(data[pos]) {
		pos++
	}
	if pos == 0 {
		return 0, fmt.Errorf("missing HTTP chunk size")
	}
	size, err := strconv.ParseUint(string(data[:pos]), 16, 64)
	if err != nil || size > uint64(int(^uint(0)>>1)) {
		return 0, fmt.Errorf("HTTP chunk size exceeds representable range")
	}
	for pos < len(data) {
		for pos < len(data) && (data[pos] == ' ' || data[pos] == '\t') {
			pos++
		}
		if pos >= len(data) || data[pos] != ';' {
			return 0, fmt.Errorf("invalid HTTP chunk extension")
		}
		pos++
		for pos < len(data) && (data[pos] == ' ' || data[pos] == '\t') {
			pos++
		}
		begin := pos
		for pos < len(data) && httpTokenByte(data[pos]) {
			pos++
		}
		if begin == pos {
			return 0, fmt.Errorf("missing HTTP chunk extension name")
		}
		next := pos
		for next < len(data) && (data[next] == ' ' || data[next] == '\t') {
			next++
		}
		if next >= len(data) || data[next] != '=' {
			continue
		}
		pos = next + 1
		for pos < len(data) && (data[pos] == ' ' || data[pos] == '\t') {
			pos++
		}
		if pos >= len(data) {
			return 0, fmt.Errorf("missing HTTP chunk extension value")
		}
		if data[pos] != '"' {
			begin = pos
			for pos < len(data) && httpTokenByte(data[pos]) {
				pos++
			}
			if begin == pos {
				return 0, fmt.Errorf("invalid HTTP chunk extension value")
			}
			continue
		}
		pos++
		closed := false
		for pos < len(data) {
			value := data[pos]
			pos++
			if value == '"' {
				closed = true
				break
			}
			if value == '\\' {
				if pos >= len(data) {
					return 0, fmt.Errorf("incomplete HTTP quoted chunk extension")
				}
				value = data[pos]
				pos++
			}
			if value == 0x7f || value < 0x20 && value != '\t' {
				return 0, fmt.Errorf("invalid HTTP quoted chunk extension")
			}
		}
		if !closed {
			return 0, fmt.Errorf("unterminated HTTP quoted chunk extension")
		}
	}
	return size, nil
}
func hexByte(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

// ValidateTrailer accepts a single CRLF-terminated field or the final empty
// line. Trailers cannot revise framing, routing or authentication metadata.
func ValidateTrailer(line []byte) error {
	if len(line) < 2 || !bytes.HasSuffix(line, []byte("\r\n")) {
		return fmt.Errorf("invalid HTTP trailer line ending")
	}
	if len(line) == 2 {
		return nil
	}
	name, _, err := parseFieldLine(line[:len(line)-2])
	if err != nil {
		return err
	}
	switch name {
	case "content-length", "transfer-encoding", "host", "connection", "trailer", "te", "upgrade", "authorization", "proxy-authorization", "proxy-authenticate", "www-authenticate", "content-encoding", "content-type", "content-range":
		return fmt.Errorf("prohibited HTTP trailer field %s", name)
	}
	return nil
}

// DecodeChunked validates the complete chunked message before allocating its
// decoded body. maxBytes bounds its absolute raw end (including preceding
// headers), decoded size, chunk framing and trailers. Coalesced later messages
// are left untouched after end. Incomplete input returns no partial body.
func DecodeChunked(payload []byte, bodyStart, maxBytes int) (end int, body []byte, complete bool, err error) {
	end, body, _, complete, err = DecodeChunkedPreview(payload, bodyStart, maxBytes, maxBytes)
	return end, body, complete, err
}

// DecodeChunkedPreview validates all raw framing before allocating at most
// maxPreview decoded bytes. bodySize counts the complete decoded content even
// when previews are disabled or truncated. Zero preview returns a nil body.
func DecodeChunkedPreview(payload []byte, bodyStart, maxBytes, maxPreview int) (end int, body []byte, bodySize int, complete bool, err error) {
	if maxBytes <= 0 || maxPreview < 0 || bodyStart < 0 || bodyStart > len(payload) || bodyStart > maxBytes {
		return 0, nil, 0, false, fmt.Errorf("invalid HTTP chunked bounds")
	}
	end, total, complete, err := scanChunks(payload, bodyStart, maxBytes, nil)
	if err != nil || !complete {
		return 0, nil, 0, complete, err
	}
	keep := min(total, maxPreview)
	if keep == 0 {
		return end, nil, total, true, nil
	}
	body = make([]byte, keep)
	offset := 0
	_, _, _, err = scanChunks(payload[:end], bodyStart, maxBytes, func(chunk []byte) {
		if offset < len(body) {
			offset += copy(body[offset:], chunk)
		}
	})
	if err != nil {
		return 0, nil, 0, false, err
	}
	return end, body, total, true, nil
}

func scanChunks(payload []byte, position, maxBytes int, consume func([]byte)) (end, total int, complete bool, err error) {
	frame := payload[:min(len(payload), maxBytes)]
	readLine := func() (line []byte, ok bool, err error) {
		if position >= len(frame) {
			if len(payload) >= maxBytes {
				return nil, false, fmt.Errorf("HTTP chunk framing byte limit exceeded")
			}
			return nil, false, nil
		}
		offset := bytes.IndexByte(frame[position:], '\n')
		if offset < 0 {
			if len(payload) >= maxBytes {
				return nil, false, fmt.Errorf("HTTP chunk framing byte limit exceeded")
			}
			return nil, false, nil
		}
		next := position + offset + 1
		line = frame[position:next]
		position = next
		return line, true, nil
	}
	for {
		line, ok, err := readLine()
		if err != nil || !ok {
			return 0, 0, false, err
		}
		size, err := ParseChunkSize(line)
		if err != nil {
			return 0, 0, false, err
		}
		if size == 0 {
			count := 0
			for {
				line, ok, err = readLine()
				if err != nil || !ok {
					return 0, 0, false, err
				}
				if err = ValidateTrailer(line); err != nil {
					return 0, 0, false, err
				}
				if len(line) == 2 {
					return position, total, true, nil
				}
				count++
				if count > 100 {
					return 0, 0, false, fmt.Errorf("HTTP trailer count exceeded")
				}
			}
		}
		if size > uint64(maxBytes-total) || size > uint64(maxBytes-position) || maxBytes-position-int(size) < 2 {
			return 0, 0, false, fmt.Errorf("HTTP chunk body byte limit exceeded")
		}
		chunkEnd := position + int(size)
		if chunkEnd+2 > len(frame) {
			return 0, 0, false, nil
		}
		if frame[chunkEnd] != '\r' || frame[chunkEnd+1] != '\n' {
			return 0, 0, false, fmt.Errorf("invalid HTTP chunk data delimiter")
		}
		if consume != nil {
			consume(frame[position:chunkEnd])
		}
		total += int(size)
		position = chunkEnd + 2
	}
}
