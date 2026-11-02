package eventanalysis

import "encoding/binary"

// validateDNSWire checks one complete DNS message without materializing names or
// trusting declared counts as allocation sizes. Unknown RR types remain opaque.
// This is structural validation, not every type-specific DNS semantic rule.
func validateDNSWire(payload []byte) bool {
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
		end, ok := dnsWireName(payload, offset, len(payload))
		if !ok || len(payload)-end < 4 {
			return false
		}
		offset = end + 4
	}
	for i := 0; i < an+ns+ar; i++ {
		end, ok := dnsWireName(payload, offset, len(payload))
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
		if !dnsWireRData(payload, kind, start, offset) {
			return false
		}
	}
	return offset == len(payload)
}

// dnsWireName returns the end of the encoded name, independently of compression
// targets. The encoded name must fit its containing field; targets refer to the
// complete message. The fixed bitmap covers all 14-bit compression offsets.
func dnsWireName(payload []byte, start, limit int) (int, bool) {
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
				return end, true
			}
			next := offset + 1 + int(label)
			expanded += 1 + int(label)
			if next > bound || expanded > 255 {
				return 0, false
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

func dnsWireRData(payload []byte, kind uint16, start, end int) bool {
	oneName := func(offset int) bool {
		next, ok := dnsWireName(payload, offset, end)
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
		next, ok := dnsWireName(payload, start, end)
		if !ok {
			return false
		}
		next, ok = dnsWireName(payload, next, end)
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
