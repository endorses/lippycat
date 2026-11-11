//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"encoding/binary"
	"math"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/types"
)

type handshakeShape struct{ ciphers, extensions, groups, points, signatures, versions, protocols, protocolBytes, names, session uint64 }
type handshakeCost struct {
	bytes uint64
	ok    bool
}

func (c *handshakeCost) add(n, size uint64) {
	if !c.ok || size != 0 && n > (math.MaxUint64-c.bytes)/size {
		c.ok = false
		return
	}
	c.bytes += n * size
}

// HandshakeRetentionBytes measures logical parser work before ParseHandshake.
// It scans only bounds and vector lengths; it neither authorizes Hello fields
// nor changes the parser's full-message validity checks. Runtime/allocator
// bookkeeping and asynchronous output custody are outside this envelope.
func HandshakeRetentionBytes(message []byte) (uint64, bool) {
	c := handshakeCost{ok: true}
	// Full-Hello duplicate bitmap, SNI bitmap, existing JA3/JA3S and JA4
	// stack buffers, sorted values, result/digest buffers, and bounded unknown
	// type/version fmt text. One-shot crypto block/state scratch is included.
	c.add(1, uint64(unsafe.Sizeof(types.TLSMetadata{}))+uint64(unsafe.Sizeof(Parser{}))+1024*8+4*8+1024+256+1024+128*2+36+32+32+256)
	c.add(3, 64+8*4+2*8+8)
	s, hello := retentionHandshakeShape(message)
	if !hello {
		return c.bytes, c.ok
	}
	// Exact make vectors consume their wire element bytes; append vectors allow
	// two coexisting growth generations plus spare slots (including short arrays).
	c.add(s.ciphers+s.groups+s.signatures+s.versions, 2)
	c.add(s.points, 1)
	c.add(s.extensions, 4*2)
	c.add(8, 2)
	c.add(s.protocols, 4*uint64(unsafe.Sizeof("")))
	c.add(4, uint64(unsafe.Sizeof("")))
	c.add(s.protocolBytes+s.names, 1)
	c.add(s.session, 4) // hex byte/string overlap
	// A uint16 needs at most five decimal digits plus one separator; point
	// formats need three digits plus one separator. JA3 owns its final string
	// while old/new appended byte arrays may coexist (four input extents).
	ja3 := handshakeCost{ok: true}
	ja3.add(1, 16)
	ja3.add(s.ciphers+s.extensions+s.groups, 6)
	ja3.add(s.points, 4)
	if !ja3.ok {
		return 0, false
	}
	c.add(ja3.bytes, 5)
	c.add(1, 32)
	// JA4 sorts copies without changing wire ordering, then hashes four-digit hex
	// values plus separators. Its fixed 36-byte final string is shared by both
	// JA4 metadata fields. Cipher and extension/signature passes reuse buffers.
	c.add(max(s.ciphers, s.extensions), 4*2)
	c.add(8, 2)
	ja4 := handshakeCost{ok: true}
	ja4.add(max(s.ciphers, s.extensions+s.signatures), 5)
	ja4.add(1, 1)
	if !ja4.ok {
		return 0, false
	}
	c.add(ja4.bytes, 4)
	c.add(1, 36)
	return c.bytes, c.ok
}

func retentionHandshakeShape(message []byte) (s handshakeShape, hello bool) {
	if len(message) < 39 || message[0] != HandshakeTypeClientHello && message[0] != HandshakeTypeServerHello {
		return s, false
	}
	server := message[0] == HandshakeTypeServerHello
	pos := 38
	session := int(message[pos])
	pos++
	if session > len(message)-pos {
		return s, false
	}
	s.session = uint64(session)
	pos += session
	if server {
		if len(message)-pos < 3 {
			return s, false
		}
		pos += 3
	} else {
		if len(message)-pos < 2 {
			return s, false
		}
		size := int(binary.BigEndian.Uint16(message[pos:]))
		pos += 2
		if size > len(message)-pos {
			return s, false
		}
		s.ciphers = uint64(size / 2)
		pos += size
		if pos == len(message) {
			return s, false
		}
		size = int(message[pos])
		pos++
		if size > len(message)-pos {
			return s, false
		}
		pos += size
	}
	if pos == len(message) {
		return s, true
	}
	if len(message)-pos < 2 {
		return s, false
	}
	size := int(binary.BigEndian.Uint16(message[pos:]))
	pos += 2
	if size != len(message)-pos {
		return s, false
	}
	for pos < len(message) {
		if len(message)-pos < 4 {
			return s, false
		}
		kind := binary.BigEndian.Uint16(message[pos:])
		size = int(binary.BigEndian.Uint16(message[pos+2:]))
		pos += 4
		if size > len(message)-pos {
			return s, false
		}
		body := message[pos : pos+size]
		pos += size
		s.extensions++
		switch kind {
		case ExtensionSNI:
			if !server {
				s.names += uint64(len(body))
			}
		case ExtensionSupportedGroups:
			if !server {
				s.groups += uint64(len(body) / 2)
			}
		case ExtensionECPointFormats:
			if !server {
				s.points += uint64(len(body))
			}
		case ExtensionSignatureAlgos:
			if !server {
				s.signatures += uint64(len(body) / 2)
			}
		case ExtensionSupportedVer:
			if !server {
				s.versions += uint64(len(body) / 2)
			}
		case ExtensionALPN:
			if len(body) < 2 {
				continue
			}
			for at := 2; at < len(body); {
				length := int(body[at])
				at++
				if length > len(body)-at {
					break
				}
				s.protocols++
				s.protocolBytes += uint64(length)
				at += length
			}
		}
	}
	return s, true
}
