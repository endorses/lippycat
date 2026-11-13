package observationscope

import (
	"encoding/binary"
	"strings"
	"unicode/utf8"
)

const fileCorrelationPrefix = "file-observation-v1\x00"
const fileCorrelationDomainPrefix = "file-correlation-domain-v1\x00"

// FileCorrelationKey identifies a physical file context for SIP and its media.
// The key is opaque local binary text, not a display, wire or authority value.
// It preserves absent identities and known-zero numeric facts. Packet-layer and
// backend interface facts are deliberately excluded: signalling and media in the
// same file context can have different IP versions, encapsulation or labels.
func FileCorrelationKey(scope Scope) (string, error) {
	if scope.InputFile() == "" {
		return "", ErrInvalidScope
	}
	key := []byte(fileCorrelationPrefix)
	for _, value := range []string{scope.NodeID(), scope.ProducerSessionID(), scope.CaptureEpoch(), scope.InputFile()} {
		key = binary.BigEndian.AppendUint32(key, uint32(len(value)))
		key = append(key, value...)
	}
	argument, argumentKnown := scope.FileArgumentIndex()
	section, sectionKnown := scope.FileSectionID()
	iface, ifaceKnown := scope.FileInterfaceID()
	domain, domainKnown := scope.ObservationDomain()
	for _, field := range []struct {
		value uint32
		known bool
	}{{argument, argumentKnown}, {section, sectionKnown}, {iface, ifaceKnown}, {domain, domainKnown}} {
		if field.known {
			key = append(key, 1)
		} else {
			key = append(key, 0)
		}
		key = binary.BigEndian.AppendUint32(key, field.value)
	}
	return string(key), nil
}

// FileStreamKey preserves packet-layer scope for byte-stream reassembly. Unlike
// a SIP/media association key it separates identical tuples in different VLANs
// or supported tunnels. Backend interface labels and indices remain excluded.
func FileStreamKey(scope Scope) (string, error) {
	if scope.InputFile() == "" {
		return "", ErrInvalidScope
	}
	scope.interfaceName = ""
	scope.interfaceIndex, scope.interfaceIndexKnown = 0, false
	return "file-stream-v1\x00" + scope.LocalKey(), nil
}

// ValidFileCorrelationKey checks the complete local representation, including
// unavailable facts, without inventing identities from a current capture owner.
func ValidFileCorrelationKey(key string) bool {
	if strings.HasPrefix(key, fileCorrelationDomainPrefix) {
		key = key[len(fileCorrelationDomainPrefix):]
		if len(key) < 4 {
			return false
		}
		key = key[4:]
	}
	return validPhysicalFileCorrelationKey(key)
}

// FileCorrelationDomainKey adds the actual native routing domain without
// replacing a captured observation-domain fact. Only a physical key is accepted;
// nested or reinterpreted domain bindings are refused.
func FileCorrelationDomainKey(physicalKey string, domain uint32) (string, error) {
	if !validPhysicalFileCorrelationKey(physicalKey) {
		return "", ErrInvalidScope
	}
	key := binary.BigEndian.AppendUint32([]byte(fileCorrelationDomainPrefix), domain)
	key = append(key, physicalKey...)
	return string(key), nil
}

func validPhysicalFileCorrelationKey(key string) bool {
	if !strings.HasPrefix(key, fileCorrelationPrefix) {
		return false
	}
	key = key[len(fileCorrelationPrefix):]
	for i := 0; i < 4; i++ {
		if len(key) < 4 {
			return false
		}
		length := binary.BigEndian.Uint32([]byte(key[:4]))
		key = key[4:]
		if length > MaxIdentifierBytes || uint64(length) > uint64(len(key)) || i == 3 && length == 0 || !utf8.ValidString(key[:length]) {
			return false
		}
		key = key[length:]
	}
	if len(key) != 20 {
		return false
	}
	for i := 0; i < 4; i++ {
		known, value := key[0], binary.BigEndian.Uint32([]byte(key[1:5]))
		key = key[5:]
		if known > 1 || known == 0 && value != 0 {
			return false
		}
	}
	return true
}
