//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"encoding/binary"
	"testing"
)

func clientHelloFixture(t *testing.T) []byte {
	t.Helper()

	extensions := []byte{}
	extensions = appendExtension(extensions, ExtensionSNI, []byte{0, 14, 0, 0, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'})
	extensions = appendExtension(extensions, ExtensionSupportedGroups, []byte{0, 6, 0x0a, 0x0a, 0, 29, 0, 23})
	extensions = appendExtension(extensions, ExtensionECPointFormats, []byte{1, 0})
	extensions = appendExtension(extensions, ExtensionSignatureAlgos, []byte{0, 4, 4, 3, 8, 4})
	extensions = appendExtension(extensions, ExtensionALPN, []byte{0, 9, 8, 'h', 't', 't', 'p', '/', '1', '.', '1'})
	extensions = appendExtension(extensions, ExtensionSupportedVer, []byte{6, 0x0a, 0x0a, 3, 4, 3, 3})

	body := make([]byte, 0, 128)
	body = binary.BigEndian.AppendUint16(body, VersionTLS12)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0) // session ID length
	body = binary.BigEndian.AppendUint16(body, 6)
	body = binary.BigEndian.AppendUint16(body, 0x0a0a)
	body = binary.BigEndian.AppendUint16(body, 0x1301)
	body = binary.BigEndian.AppendUint16(body, 0x1302)
	body = append(body, 1, 0) // compression methods
	body = binary.BigEndian.AppendUint16(body, uint16(len(extensions)))
	body = append(body, extensions...)

	handshake := []byte{HandshakeTypeClientHello, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	handshake = append(handshake, body...)
	record := []byte{RecordTypeHandshake, 3, 1}
	record = binary.BigEndian.AppendUint16(record, uint16(len(handshake)))
	return append(record, handshake...)
}

func appendExtension(dst []byte, extensionType uint16, data []byte) []byte {
	dst = binary.BigEndian.AppendUint16(dst, extensionType)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(data)))
	return append(dst, data...)
}
