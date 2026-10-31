//go:build cli || hunter || processor || tap || tui || all

package http

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPacketHTTPBodyCaptureIsExplicitAndBounded(t *testing.T) {
	for _, body := range []string{
		"Content-Length: 6\r\n\r\nsecretGET /other HTTP/1.1\r\n\r\n",
		"Transfer-Encoding: chunked\r\n\r\n6\r\nsecret\r\n0\r\n\r\nGET /other HTTP/1.1\r\n\r\n",
	} {
		payload := []byte("POST /upload HTTP/1.1\r\n" + body)
		for _, capture := range []bool{false, true} {
			p := NewParserWithConfig(ParserConfig{CaptureBody: capture, MaxBodySize: 3})
			m := p.ParsePayload(payload)
			require.NotNil(t, m)
			require.Equal(t, 6, m.BodySize)
			if capture {
				require.Equal(t, "sec", m.BodyPreview)
				require.True(t, m.BodyTruncated)
			} else {
				require.Empty(t, m.BodyPreview)
			}
		}
	}
}

func TestPacketHTTPDoesNotPublishAmbiguousOrIncompleteHeaders(t *testing.T) {
	for _, payload := range []string{
		"GET / HTTP/1.1\r\nHost: private",
		"GET / HTTP/1.1\r\nHost: one.test\r\nHost: two.test\r\n\r\n",
		"POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
	} {
		require.Nil(t, NewParser().ParsePayload([]byte(payload)))
	}
}
