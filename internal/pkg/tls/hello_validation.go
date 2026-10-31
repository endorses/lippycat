//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"encoding/binary"

	"github.com/endorses/lippycat/internal/pkg/tls/hello"
)

// validHello checks the entire hello before any fields become selectable. Opaque
// extensions need intact framing; understood vectors must consume their bodies
// exactly so malformed suffixes cannot masquerade as a valid field prefix.
func validHello(message []byte, server bool) bool {
	if len(message) < 39 {
		return false
	}
	pos := 38
	sessionLength := int(message[pos])
	pos++
	if sessionLength > 32 || pos+sessionLength > len(message) {
		return false
	}
	pos += sessionLength
	if server {
		if pos+3 > len(message) {
			return false
		}
		pos += 3 // Selected cipher and compression.
	} else {
		if pos+2 > len(message) {
			return false
		}
		length := int(binary.BigEndian.Uint16(message[pos:]))
		pos += 2
		if length == 0 || length%2 != 0 || pos+length+1 > len(message) {
			return false
		}
		pos += length
		length = int(message[pos])
		pos++
		if length == 0 || pos+length > len(message) {
			return false
		}
		pos += length
	}
	// Both pre-TLS1.3 hello forms can omit the extension vector entirely.
	if pos == len(message) {
		return true
	}
	if pos+2 > len(message) {
		return false
	}
	length := int(binary.BigEndian.Uint16(message[pos:]))
	pos += 2
	if pos+length != len(message) {
		return false
	}
	var seen [1024]uint64 // All extension IDs, including unknown and GREASE values.
	for pos < len(message) {
		if pos+4 > len(message) {
			return false
		}
		kind := binary.BigEndian.Uint16(message[pos:])
		length = int(binary.BigEndian.Uint16(message[pos+2:]))
		pos += 4
		if pos+length > len(message) {
			return false
		}
		mask := uint64(1) << (kind % 64)
		if seen[kind/64]&mask != 0 {
			return false
		}
		seen[kind/64] |= mask
		body := message[pos : pos+length]
		if server {
			if !validServerExtension(kind, body) {
				return false
			}
		} else if !validClientExtension(kind, body) {
			return false
		}
		pos += length
	}
	return true
}

func validClientExtension(kind uint16, body []byte) bool {
	switch kind {
	case ExtensionSNI:
		if len(body) < 2 || int(binary.BigEndian.Uint16(body))+2 != len(body) || len(body) == 2 {
			return false
		}
		var seen [4]uint64
		for pos := 2; pos < len(body); {
			if pos+3 > len(body) {
				return false
			}
			nameType := body[pos]
			length := int(binary.BigEndian.Uint16(body[pos+1:]))
			pos += 3
			mask := uint64(1) << (nameType % 64)
			if seen[nameType/64]&mask != 0 || length == 0 || pos+length > len(body) {
				return false
			}
			seen[nameType/64] |= mask
			pos += length
		}
	case ExtensionSupportedGroups, ExtensionSignatureAlgos:
		if len(body) < 4 {
			return false
		}
		length := int(binary.BigEndian.Uint16(body))
		return length >= 2 && length%2 == 0 && length+2 == len(body)
	case ExtensionECPointFormats, ExtensionSupportedVer:
		if len(body) < 2 {
			return false
		}
		length := int(body[0])
		if length == 0 || length+1 != len(body) {
			return false
		}
		if kind == ExtensionSupportedVer && length%2 != 0 {
			return false
		}
	case ExtensionALPN:
		if len(body) < 3 || int(binary.BigEndian.Uint16(body))+2 != len(body) {
			return false
		}
		for pos := 2; pos < len(body); {
			length := int(body[pos])
			pos++
			if length == 0 || pos+length > len(body) {
				return false
			}
			pos += length
		}
	}
	return true
}

func isHelloRetryRequest(message []byte) bool {
	return len(message) >= 38 && hello.IsRetryRandom(message[6:38])
}

// Server replies use the common vector encodings except for an empty SNI
// acknowledgment, one selected ALPN protocol and one selected TLS version.
func validServerExtension(kind uint16, body []byte) bool {
	switch kind {
	case ExtensionSNI:
		return len(body) == 0
	case ExtensionSupportedVer:
		return len(body) == 2
	case ExtensionALPN:
		return validClientExtension(kind, body) && len(body) == int(body[2])+3
	default:
		return validClientExtension(kind, body)
	}
}
