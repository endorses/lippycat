//go:build cli || hunter || processor || tap || tui || all

package http

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSharedHTTPChunkSizeGrammar(t *testing.T) {
	for _, line := range []string{"a\r\n", "A;name\r\n", "a; name=value;other=\"quoted\\\";value\"\r\n", "a \t; name \t= \t\"\"\r\n", "000A;name=token\r\n"} {
		size, err := ParseChunkSize([]byte(line))
		require.NoError(t, err, line)
		require.EqualValues(t, 10, size)
	}
	size, err := ParseChunkSize([]byte("0;end=yes\r\n"))
	require.NoError(t, err)
	require.Zero(t, size)
	for _, line := range []string{"\r\n", "a\n", " a\r\n", "+a\r\n", "-a\r\n", "0xa\r\n", "a \r\n", "a;\r\n", "a;name=\r\n", "a;name=\"unclosed\r\n", "a;name=\"bad\x00\"\r\n", "a;name=\"bad\\\r\n", "a;name=token garbage\r\n", "10000000000000000\r\n", "ffffffffffffffff\r\n", "a;name=\"x\"y\r\n"} {
		_, err := ParseChunkSize([]byte(line))
		require.Error(t, err, line)
	}
}

func TestSharedHTTPChunkTrailers(t *testing.T) {
	for _, line := range []string{"\r\n", "X-Digest: value\r\n", "X!Token: value\r\n"} {
		require.NoError(t, ValidateTrailer([]byte(line)), line)
	}
	for _, line := range []string{"X: value\n", " X: value\r\n", "X : value\r\n", "X: bad\x00value\r\n", "Content-Length: 1\r\n", "Transfer-Encoding: chunked\r\n", "Host: elsewhere\r\n", "Connection: close\r\n", "Authorization: value\r\n"} {
		require.Error(t, ValidateTrailer([]byte(line)), line)
	}
}

func TestSharedHTTPChunkDecodeSegmentsBoundsAndCoalescing(t *testing.T) {
	prefix := "HEADERS"
	chunks := "3;test=\"x\"\r\nabc\r\n2\r\nde\r\n0\r\nX-Digest: value\r\n\r\n"
	raw := prefix + chunks
	for size := len(prefix); size < len(raw); size++ {
		end, body, complete, err := DecodeChunked([]byte(raw[:size]), len(prefix), len(raw))
		require.NoError(t, err, "prefix %d", size)
		require.False(t, complete)
		require.Zero(t, end)
		require.Nil(t, body)
	}
	end, body, complete, err := DecodeChunked([]byte(raw+"NEXT MESSAGE"), len(prefix), len(raw))
	require.NoError(t, err)
	require.True(t, complete)
	require.Equal(t, len(raw), end)
	require.Equal(t, "abcde", string(body))
	_, body, _, err = DecodeChunked([]byte(raw), len(prefix), len(raw)-1)
	require.Error(t, err)
	require.Nil(t, body)
	_, body, _, err = DecodeChunked([]byte(prefix+"100000\r\n"), len(prefix), 1024)
	require.Error(t, err)
	require.Nil(t, body)
	for _, chunks := range []string{"+3\r\nabc\r\n0\r\n\r\n", "3\r\nabc\n0\r\n\r\n", "3\r\nabcXX0\r\n\r\n", "0\r\nContent-Length: 1\r\n\r\n", "0\r\n folded\r\n\r\n", "0\r\n" + strings.Repeat("X: y\r\n", 101) + "\r\n"} {
		_, body, _, err := DecodeChunked([]byte(chunks), 0, 4096)
		require.Error(t, err, chunks)
		require.Nil(t, body)
	}
	for _, start := range []int{-1, 100} {
		_, _, _, err := DecodeChunked([]byte("0\r\n\r\n"), start, 100)
		require.Error(t, err)
	}
	_, _, _, err = DecodeChunked(nil, 0, 0)
	require.Error(t, err)
}

func TestSharedHTTPChunkPreviewBoundsRetainFullValidationAndCounts(t *testing.T) {
	raw := []byte("3\r\nabc\r\n4\r\ndefg\r\n0\r\nX: y\r\n\r\n")
	for _, preview := range []int{0, 1, 3, 4, 7, 100} {
		end, body, total, complete, err := DecodeChunkedPreview(raw, 0, len(raw), preview)
		require.NoError(t, err)
		require.True(t, complete)
		require.Equal(t, len(raw), end)
		require.Equal(t, 7, total)
		require.Equal(t, "abcdefg"[:min(7, preview)], string(body))
		require.Equal(t, min(7, preview), len(body))
		require.Equal(t, len(body), cap(body), "preview retains no uncounted spare body capacity")
		if preview == 0 {
			require.Nil(t, body)
		}
	}
	for _, raw := range [][]byte{[]byte("3\r\nabc\r\n4\r\ndefgXX0\r\n\r\n"), []byte("3\r\nabc\r\n0\r\nContent-Length: 3\r\n\r\n")} {
		for _, preview := range []int{0, 1} {
			end, body, total, complete, err := DecodeChunkedPreview(raw, 0, len(raw), preview)
			require.Error(t, err, "malformed suffix must be checked even after preview fills")
			require.Zero(t, end)
			require.Nil(t, body)
			require.Zero(t, total)
			require.False(t, complete)
		}
	}
	for size := 0; size < len(raw); size++ {
		_, body, total, complete, err := DecodeChunkedPreview(raw[:size], 0, len(raw), 1)
		require.NoError(t, err)
		require.Nil(t, body)
		require.Zero(t, total)
		require.False(t, complete)
	}
	_, _, _, _, err := DecodeChunkedPreview(raw, 0, len(raw), -1)
	require.Error(t, err)
}
