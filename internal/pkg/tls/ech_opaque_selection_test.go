//go:build cli || hunter || tap || tui || all

package tls

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

func opaqueECHHello(outer string) []byte {
	extensions := []byte{}
	if outer != "" {
		names := binary.BigEndian.AppendUint16(nil, uint16(3+len(outer)))
		names = append(names, 0)
		names = binary.BigEndian.AppendUint16(names, uint16(len(outer)))
		names = append(names, outer...)
		extensions = appendExtension(extensions, ExtensionSNI, names)
	}
	// The payload is deliberately recognizable as another SNI vector. It is
	// opaque application data, never an independently selectable clear name.
	hidden := "hidden.private.test"
	inner := binary.BigEndian.AppendUint16(nil, uint16(3+len(hidden)))
	inner = append(inner, 0)
	inner = binary.BigEndian.AppendUint16(inner, uint16(len(hidden)))
	inner = append(inner, hidden...)
	body := []byte{0, 0, 1, 0, 1, 7, 0, 0} // outer type, HPKE suite, config ID, empty enc
	body = binary.BigEndian.AppendUint16(body, uint16(len(inner)))
	body = append(body, inner...)
	extensions = appendExtension(extensions, ExtensionEncryptedClientHello, body)
	hello := binary.BigEndian.AppendUint16(nil, VersionTLS12)
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 0, 0, 2, 0x13, 1, 1, 0)
	hello = binary.BigEndian.AppendUint16(hello, uint16(len(extensions)))
	hello = append(hello, extensions...)
	message := append([]byte{HandshakeTypeClientHello, byte(len(hello) >> 16), byte(len(hello) >> 8), byte(len(hello))}, hello...)
	return append(binary.BigEndian.AppendUint16([]byte{RecordTypeHandshake, 3, 3}, uint16(len(message))), message...)
}
func TestECHOpaqueInnerNeverBecomesSelectableSNI(t *testing.T) {
	for _, outer := range []string{"", "cover.public.test"} {
		t.Run(outer, func(t *testing.T) {
			m := NewParser().ParsePayload(opaqueECHHello(outer))
			require.NotNil(t, m)
			require.True(t, m.ClientHelloObserved)
			require.True(t, m.ECHOffered)
			require.Equal(t, outer, m.SNI)
			require.False(t, NewContentFilter(ContentFilterConfig{SNIPatterns: []string{"hidden.private.test", "*.private.test"}}).Match(m))
			require.Equal(t, outer != "", NewContentFilter(ContentFilterConfig{SNIPatterns: []string{"*"}}).Match(m))
			if outer != "" {
				require.True(t, NewContentFilter(ContentFilterConfig{SNIPatterns: []string{outer}}).Match(m))
			}
		})
	}
}
