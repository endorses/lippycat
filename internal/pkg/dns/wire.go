package dns

import (
	"crypto/sha256"
	"encoding/binary"
)

// ValidateWire checks one complete DNS message without materializing names or
// trusting declared counts as allocation sizes. Unknown RR types remain opaque.
// This is structural validation, not every type-specific DNS semantic rule.
func ValidateWire(payload []byte) bool {
	if len(payload) < 12 || len(payload) > 65535 {
		return false
	}
	qd := int(binary.BigEndian.Uint16(payload[4:6]))
	an := int(binary.BigEndian.Uint16(payload[6:8]))
	ns := int(binary.BigEndian.Uint16(payload[8:10]))
	ar := int(binary.BigEndian.Uint16(payload[10:12]))
	// A root question needs five bytes; a root-owner RR needs eleven.
	if uint64(qd)*5+uint64(an+ns+ar)*11 > uint64(len(payload)-12) {
		return false
	}
	offset := 12
	for i := 0; i < qd; i++ {
		end, ok := WireNameEnd(payload, offset, len(payload))
		if !ok || len(payload)-end < 4 {
			return false
		}
		offset = end + 4
	}
	for i := 0; i < an+ns+ar; i++ {
		end, ok := WireNameEnd(payload, offset, len(payload))
		if !ok || len(payload)-end < 10 {
			return false
		}
		kind := binary.BigEndian.Uint16(payload[end : end+2])
		length := int(binary.BigEndian.Uint16(payload[end+8 : end+10]))
		start := end + 10
		if length > len(payload)-start {
			return false
		}
		offset = start + length
		if !wireRData(payload, kind, start, offset) {
			return false
		}
	}
	return offset == len(payload)
}

// WireNameEnd returns the end of the encoded name, independently of compression
// targets. The encoded name must fit its containing field; targets refer to the
// complete message. The fixed bitmap covers all 14-bit compression offsets.
func WireNameEnd(payload []byte, start, limit int) (int, bool) {
	return walkWireName(payload, start, limit, nil)
}
func walkWireName(payload []byte, start, limit int, labelBytes func([]byte)) (int, bool) {
	if start < 0 || limit > len(payload) || start >= limit {
		return 0, false
	}
	var visited [256]uint64
	offset, end, expanded := start, -1, 1 // Include the terminating root octet.
	depth := 1                            // Match the downstream decoder's maximum recursion level of 255.
	for {
		bound := limit
		if end >= 0 {
			bound = len(payload)
		}
		if offset >= bound {
			return 0, false
		}
		label := payload[offset]
		switch label & 0xc0 {
		case 0:
			if label == 0 {
				if end < 0 {
					end = offset + 1
				}
				if labelBytes != nil {
					labelBytes(nil)
				}
				return end, true
			}
			next := offset + 1 + int(label)
			expanded += 1 + int(label)
			if next > bound || expanded > 255 {
				return 0, false
			}
			if labelBytes != nil {
				labelBytes(payload[offset+1 : next])
			}
			offset = next
		case 0xc0:
			if bound-offset < 2 {
				return 0, false
			}
			target := int(binary.BigEndian.Uint16(payload[offset:offset+2]) & 0x3fff)
			// Compression refers to a prior name occurrence, never the header
			// or a forward position. A chain must also fit decoder recursion.
			depth++
			if target < 12 || target >= offset || depth > 255 {
				return 0, false
			}
			bit := uint64(1) << uint(target%64)
			if visited[target/64]&bit != 0 {
				return 0, false
			}
			visited[target/64] |= bit
			if end < 0 {
				end = offset + 2
			}
			offset = target
		default:
			return 0, false // Reserved label kinds are not ordinary DNS labels.
		}
	}
}

func wireRData(payload []byte, kind uint16, start, end int) bool {
	oneName := func(offset int) bool {
		next, ok := WireNameEnd(payload, offset, end)
		return ok && next == end
	}
	switch kind {
	case 1: // A
		return end-start == 4
	case 28: // AAAA
		return end-start == 16
	case 2, 3, 4, 5, 7, 8, 9, 12, 39: // NS, MD, MF, CNAME, MB, MG, MR, PTR, DNAME
		return oneName(start)
	case 15: // MX: preference, exchange
		return end-start >= 3 && oneName(start+2)
	case 33: // SRV: priority, weight, port, target
		return end-start >= 7 && oneName(start+6)
	case 6: // SOA: two names and five uint32 fields
		next, ok := WireNameEnd(payload, start, end)
		if !ok {
			return false
		}
		next, ok = WireNameEnd(payload, next, end)
		return ok && end-next == 20
	case 13, 16: // HINFO and TXT character strings
		count := 0
		for offset := start; offset < end; count++ {
			length := int(payload[offset])
			offset++
			if length > end-offset {
				return false
			}
			offset += length
		}
		if kind == 13 {
			return count == 2
		}
		return count > 0
	case 41: // EDNS option code, length, data
		for offset := start; offset < end; {
			if end-offset < 4 {
				return false
			}
			length := int(binary.BigEndian.Uint16(payload[offset+2 : offset+4]))
			offset += 4
			if length > end-offset {
				return false
			}
			offset += length
		}
		return true
	case 256: // URI priority and weight
		return end-start >= 4
	default:
		return true
	}
}

// QuestionIdentity validates one complete DNS message and hashes its opcode and
// ordered question vector. Transaction ID, QR and response-only flags do not
// affect identity. Each expanded name keeps DNS label-length boundaries and
// folds only ASCII A-Z; raw binary label bytes are never sanitized to UTF-8.
// Thus alternate compression spellings and ASCII letter case are equivalent,
// while a literal dot inside one label cannot alias two separate labels. QTYPE,
// QCLASS, question count and order remain distinguishing facts. The caller must
// keep payload immutable until this allocation-free operation returns.
func QuestionIdentity(payload []byte) ([32]byte, uint16, bool) {
	if !ValidateWire(payload) {
		return [32]byte{}, 0, false
	}
	count := binary.BigEndian.Uint16(payload[4:6])
	h := sha256.New()
	h.Write([]byte("lippycat-dns-questions-v1\x00"))
	header := [3]byte{(payload[2] >> 3) & 15, payload[4], payload[5]}
	h.Write(header[:])
	offset := 12
	var label [64]byte
	visit := func(value []byte) {
		label[0] = byte(len(value))
		for i, b := range value {
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			label[i+1] = b
		}
		h.Write(label[:len(value)+1])
	}
	for i := uint16(0); i < count; i++ {
		end, ok := walkWireName(payload, offset, len(payload), visit)
		if !ok || len(payload)-end < 4 {
			return [32]byte{}, 0, false
		}
		h.Write(payload[end : end+4])
		offset = end + 4
	}
	var result [32]byte
	h.Sum(result[:0])
	return result, count, true
}
