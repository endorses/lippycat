//go:build hunter || tap || all

package protocolmeta

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func hintTLSHello() []byte {
	payload := make([]byte, 52)
	copy(payload, []byte{22, 3, 3, 0, 47, 1, 0, 0, 43, 3, 3})
	copy(payload[44:], []byte{0, 2, 0x13, 1, 1, 0, 0, 0})
	return payload
}

func TestReassemblyHintMatchesDiscardedFullMetadata(t *testing.T) {
	payloads := [][]byte{
		nil, []byte("random payload"), hintTLSHello(),
		[]byte("GET /search?q=cat HTTP/1.1\r\nHost: example.test\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody"),
		[]byte("HTTP/1.1 999 Invalid\r\n\r\n"),
		[]byte("INVALID / HTTP/1.1\r\n\r\n"),
		[]byte("GET /" + strings.Repeat("x", 8192) + " HTTP/1.1\r\n\r\n"),
	}
	for _, payload := range payloads {
		for end := 0; end <= len(payload); end++ {
			packet := testTCPPacket(t, payload[:end])
			full := Enrich(packet, nil, true)
			wantHint := ""
			if full.Http != nil {
				wantHint = "http"
			} else if full.Tls != nil {
				wantHint = "tls"
			}
			full.Http, full.Tls = nil, nil
			actual, hint := EnrichForReassembly(packet)
			require.Equal(t, full, actual)
			if wantHint != "" {
				require.Equal(t, wantHint, hint)
			} else {
				if hint != "" {
					require.Equal(t, "http", hint)
					require.Contains(t, string(payload[:end]), "\r\n")
					require.True(t, bytes.HasPrefix(payload[:end], []byte("GET ")) || bytes.HasPrefix(payload[:end], []byte("HTTP/")))
				}
			}
		}
	}
}

func BenchmarkReassemblyHintTLS(b *testing.B) {
	// Packet construction is outside the measured loops.
	packet := testTCPPacket(b, hintTLSHello())
	for _, full := range []bool{true, false} {
		b.Run(fmt.Sprintf("full=%t", full), func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				if full {
					Enrich(packet, nil, false)
				} else {
					EnrichForReassembly(packet)
				}
			}
		})
	}
}

func TestTLSFramingHintDoesNotAuthorizeMalformedHelloFields(t *testing.T) {
	payload := hintTLSHello()
	// A complete record and handshake carrying an incomplete extension header.
	payload = append(payload, 255)
	payload[4]++
	payload[8]++
	payload[len(payload)-2] = 1
	packet := testTCPPacket(t, payload)
	require.Nil(t, Enrich(packet, nil, false).Tls)
	metadata, hint := EnrichForReassembly(packet)
	require.Equal(t, "tls", hint)
	require.Nil(t, metadata.Tls)
}

func TestHTTPFramingHintDoesNotAuthorizeIncompleteOrInvalidHeaders(t *testing.T) {
	for _, payload := range []string{
		"GET / HTTP/1.1\r\nHost: exam",
		"GET / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
	} {
		packet := testTCPPacket(t, []byte(payload))
		require.Nil(t, Enrich(packet, nil, false).Http)
		metadata, hint := EnrichForReassembly(packet)
		require.Equal(t, "http", hint)
		require.Nil(t, metadata.Http)
	}
}
