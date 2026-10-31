//go:build cli || hunter || processor || tap || tui || all

package http

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSharedHTTPFramingCompleteHeadersAndCoalescing(t *testing.T) {
	input := "POST /path?q=one HTTP/1.1\r\nHost: example.test\r\nContent-Length: 005, 5\r\nContent-Length: 5\r\nX-Ordinary: a\r\nX-Ordinary: b\r\n\r\n"
	for end := 0; end < len(input); end++ {
		head, complete, err := ParseHead([]byte(input[:end]), len(input))
		require.NoError(t, err, "prefix %d", end)
		require.False(t, complete)
		require.Nil(t, head)
	}
	head, complete, err := ParseHead([]byte(input+"abcdeGET /next HTTP/1.1\r\n\r\n"), len(input))
	require.NoError(t, err)
	require.True(t, complete)
	require.Equal(t, len(input), head.Bytes)
	require.True(t, head.HasContentLength)
	require.EqualValues(t, 5, head.Metadata.ContentLength)
	require.Equal(t, "example.test", head.Metadata.Host)
	require.Equal(t, "/path", head.Metadata.Path)
	require.Equal(t, "q=one", head.Metadata.QueryString)
	require.Equal(t, "a, b", head.Metadata.Headers["x-ordinary"])
	require.Equal(t, BodyPlan{Kind: BodyFixed, Length: 5}, head.Plan(""))
	_, _, err = ParseHead([]byte(input), len(input)-1)
	require.Error(t, err)
}

func TestSharedHTTPFramingRejectsAmbiguousOrMalformedHeaders(t *testing.T) {
	for _, headers := range []string{
		"Content-Length: 1\r\nContent-Length: 2\r\n", "Content-Length: 1, 2\r\n", "Content-Length: -1\r\n", "Content-Length: +1\r\n", "Content-Length: 1x\r\n", "Content-Length: 9223372036854775808\r\n", "Content-Length: \r\n", "Content-Length: 1,\r\n",
		"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n", "Transfer-Encoding: gzip, chunked\r\n", "Transfer-Encoding: chunked, gzip\r\n", "Transfer-Encoding: xchunked\r\n", "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n", "Transfer-Encoding: \r\n",
		"Host: first.test\r\nHost: first.test\r\n", "Host: a.test,b.test\r\n", "Host: a.test b.test\r\n", "Host: \r\n", "Host: user@a.test\r\n",
		"Content-Length : 0\r\n", " X: folded\r\n", "X: okay\r\n folded\r\n", "X: embedded\x00value\r\n", "X: bare\rvalue\r\n", "not-a-header\r\n", "GET /replacement HTTP/1.1\r\n",
	} {
		t.Run(headers, func(t *testing.T) {
			h, complete, err := ParseHead([]byte("GET / HTTP/1.1\r\n"+headers+"\r\n"), 4096)
			require.Error(t, err)
			require.True(t, complete)
			require.Nil(t, h)
		})
	}
	for _, start := range []string{"GET / HTTP/2.0", "GET / HTTP/9.9", "GET  / HTTP/1.1", "GET /\tpath HTTP/1.1", "HTTP/1.1 99 Bad", "HTTP/1.1 600 Bad", "HTTP/1.1 abc Bad", "HTTP/1.1 200", "HTTP/1.1 200 bad\x00reason"} {
		h, _, err := ParseHead([]byte(start+"\r\n\r\n"), 4096)
		require.Error(t, err, start)
		require.Nil(t, h)
	}
	for _, input := range []string{"GET / HTTP/1.1\n\n", "GET / HTTP/1.1\rX"} {
		h, _, err := ParseHead([]byte(input), 4096)
		require.Error(t, err)
		require.Nil(t, h)
	}
	_, _, err := ParseHead([]byte(strings.Repeat("x", 10)), 10)
	require.Error(t, err)
	valid := "GET / HTTP/1.1\r\n" + strings.Repeat("X: y\r\n", 100) + "\r\n"
	h, _, err := ParseHead([]byte(valid), 4096)
	require.NoError(t, err)
	require.NotNil(t, h)
	_, _, err = ParseHead([]byte(strings.Replace(valid, "\r\n\r\n", "\r\nX: excess\r\n\r\n", 1)), 4096)
	require.Error(t, err)
}

func TestSharedHTTPFramingBodyPlans(t *testing.T) {
	for _, tc := range []struct {
		start, headers, method string
		kind                   BodyKind
		length                 int64
	}{
		{"GET / HTTP/1.1", "", "", BodyNone, 0},
		{"POST / HTTP/1.1", "Transfer-Encoding: ChUnKeD\r\n", "", BodyChunked, 0},
		{"HTTP/1.1 200 OK", "Content-Length: 9\r\n", "HEAD", BodyNone, 0},
		{"HTTP/1.1 103 Early Hints", "Content-Length: 9\r\n", "GET", BodyNone, 0},
		{"HTTP/1.1 204 No Content", "Transfer-Encoding: chunked\r\n", "GET", BodyNone, 0},
		{"HTTP/1.1 304 Not Modified", "Content-Length: 9\r\n", "GET", BodyNone, 0},
		{"HTTP/1.1 101 Switching Protocols", "", "GET", BodyTunnel, 0},
		{"HTTP/1.1 200 Connection Established", "Content-Length: 9\r\n", "CONNECT", BodyTunnel, 0},
		{"HTTP/1.1 403 Forbidden", "Content-Length: 9\r\n", "CONNECT", BodyFixed, 9},
		{"HTTP/1.1 200 OK", "", "", BodyUntilEOF, 0},
		{"HTTP/1.0 200 OK", "Content-Length: 0\r\n", "GET", BodyFixed, 0},
	} {
		t.Run(tc.start+tc.headers+tc.method, func(t *testing.T) {
			h, complete, err := ParseHead([]byte(tc.start+"\r\n"+tc.headers+"\r\n"), 4096)
			require.NoError(t, err)
			require.True(t, complete)
			require.Equal(t, BodyPlan{Kind: tc.kind, Length: tc.length}, h.Plan(tc.method))
		})
	}
}

func TestSharedHTTPFramingHeaderCountRejectedBeforeProjection(t *testing.T) {
	// Count validation must precede both field projection and allocation of the
	// split-line descriptor vector, even when tiny lines fit the byte envelope.
	for _, count := range []int{101, 10000} {
		input := []byte("not-a-valid-start\r\n" + strings.Repeat("X: y\r\n", count) + "\r\n")
		head, complete, err := ParseHead(input, len(input))
		require.Error(t, err)
		require.Equal(t, "HTTP header count exceeded", err.Error(), "reject excess fields before parsing/projecting the first line")
		require.True(t, complete)
		require.Nil(t, head)
	}
}

func TestSharedHTTPFramingLengthErrorsDoNotExposeCapturedValues(t *testing.T) {
	for _, value := range []string{"9223372036854775808", strings.Repeat("93847162", 512), "93847162secret", "-93847162"} {
		input := []byte("POST / HTTP/1.1\r\nContent-Length: " + value + "\r\n\r\n")
		head, complete, err := ParseHead(input, len(input))
		require.Error(t, err)
		require.Equal(t, "invalid HTTP Content-Length", err.Error())
		require.NotContains(t, err.Error(), "93847162")
		require.NotContains(t, err.Error(), "9223372036854775808")
		require.True(t, complete)
		require.Nil(t, head)
	}
}

func TestSharedHTTPFramingLongRepeatedLengthList(t *testing.T) {
	// Many equivalent values are valid without requiring a temporary descriptor
	// for each comma-separated item. A conflicting suffix still invalidates all.
	values := strings.Repeat("5,", 10000) + "5"
	input := []byte("POST / HTTP/1.1\r\nContent-Length: " + values + "\r\n\r\n")
	head, complete, err := ParseHead(input, len(input))
	require.NoError(t, err)
	require.True(t, complete)
	require.True(t, head.HasContentLength)
	require.EqualValues(t, 5, head.Metadata.ContentLength)
	input = []byte("POST / HTTP/1.1\r\nContent-Length: " + values + ",6\r\n\r\n")
	head, complete, err = ParseHead(input, len(input))
	require.Error(t, err)
	require.True(t, complete)
	require.Nil(t, head)
}
