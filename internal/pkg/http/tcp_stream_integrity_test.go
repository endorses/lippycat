//go:build cli || all

package http

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/stretchr/testify/require"
)

type httpIntegritySG struct {
	data []byte
	skip int
}

func (s httpIntegritySG) Lengths() (int, int)                  { return len(s.data), 0 }
func (s httpIntegritySG) Fetch(n int) []byte                   { return s.data[:n] }
func (s httpIntegritySG) KeepFrom(int)                         {}
func (s httpIntegritySG) CaptureInfo(int) gopacket.CaptureInfo { return gopacket.CaptureInfo{} }
func (s httpIntegritySG) Info() (reassembly.TCPFlowDirection, bool, bool, int) {
	return reassembly.TCPDirClientToServer, false, false, s.skip
}
func (s httpIntegritySG) Stats() reassembly.TCPAssemblyStats { return reassembly.TCPAssemblyStats{} }

type integrityHTTPHandler struct{ messages []*types.HTTPMetadata }

func (h *integrityHTTPHandler) HandleHTTPMessage(m *types.HTTPMetadata, _ string, _ gopacket.Flow) {
	h.messages = append(h.messages, m)
}

func runIntegrityHTTP(t *testing.T, input string, finish func(*capture.TCPHalfStream)) []*types.HTTPMetadata {
	t.Helper()
	native, reader := capture.NewTCPHalfStream()
	defer reader.Close()
	handler := &integrityHTTPHandler{}
	factory := &httpStreamFactory{handler: handler, captureBody: true, maxBodySize: 1024, activeGoroutines: 1}
	stream := createHTTPStream(reader, context.Background(), factory, gopacket.Flow{}, gopacket.Flow{}, strings.HasPrefix(input, "HTTP/"), "test")
	native.ReassembledSG(httpIntegritySG{data: []byte(input), skip: -1}, nil)
	finish(native)
	done := make(chan struct{})
	go func() { defer close(done); stream.run() }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("HTTP stream did not stop")
	}
	return handler.messages
}

func TestHTTPIntegrityDoesNotEmitIncompleteMessages(t *testing.T) {
	for _, input := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n", // incomplete headers
		"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nabc",
		"HTTP/1.1 200 OK\r\n\r\npartial close body",
		"POST /upload HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc",
	} {
		for _, fault := range []string{"gap", "conflict", "overflow"} {
			t.Run(input+fault, func(t *testing.T) {
				got := runIntegrityHTTP(t, input, func(s *capture.TCPHalfStream) {
					switch fault {
					case "gap":
						s.ReassembledSG(httpIntegritySG{skip: 4}, nil)
					case "conflict":
						s.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.ConflictingOverlap})
					case "overflow": // The parser starts after this burst, so its blocked pipe
						// pump cannot drain the bounded queue.
						for i := 0; i < 128; i++ {
							s.ReassembledSG(httpIntegritySG{data: []byte("x")}, nil)
						}
					}
				})
				require.Empty(t, got)
			})
		}
	}
}

func TestHTTPNormalEOFCompletesOnlyValidFraming(t *testing.T) {
	for _, tt := range []struct {
		input, body string
		want        bool
	}{
		{"HTTP/1.1 200 OK\r\n\r\nclose body", "close body", true},
		{"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", "abc", true},
		{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-Trailer: value\r\n\r\n", "abc", true},
		{"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc", "", false},
		{"HTTP/1.1 200 OK\r\nIncomplete: yes", "", false},
	} {
		t.Run(tt.input, func(t *testing.T) {
			got := runIntegrityHTTP(t, tt.input, func(s *capture.TCPHalfStream) { s.ReassemblyComplete(nil) })
			if !tt.want {
				require.Empty(t, got)
				return
			}
			require.Len(t, got, 1)
			require.Equal(t, tt.body, got[0].BodyPreview)
		})
	}
}

func TestHTTPBodyPropagatesIntegrityError(t *testing.T) {
	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer pr.Close()
	s := &HTTPStream{safeReader: newSafeHTTPReader(pr, ctx)}
	defer s.safeReader.close()
	go func() { _, _ = pw.Write([]byte("abc")); _ = pw.CloseWithError(capture.ErrTCPStreamIntegrity) }()
	m := &types.HTTPMetadata{Type: "response", ContentLength: 9, Headers: map[string]string{"content-length": "9"}}
	require.ErrorIs(t, s.readBody(m), capture.ErrTCPStreamIntegrity)
}

// Supply the complete captured prefix before the terminal error: this exercises
// partially populated HTTP parser state rather than only an already-failed pipe.
type terminalHTTPReader struct{ prefix *strings.Reader }

func (r terminalHTTPReader) Read(p []byte) (int, error) {
	n, err := r.prefix.Read(p)
	if err == io.EOF {
		return n, capture.ErrTCPStreamIntegrity
	}
	return n, err
}
func TestHTTPPartialParserStateDoesNotCompleteOnIntegrityError(t *testing.T) {
	for _, input := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n8\r\nabc",
		"HTTP/1.1 200 OK\r\n\r\npartial close body",
		"POST /upload HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc",
	} {
		t.Run(input, func(t *testing.T) {
			handler := &integrityHTTPHandler{}
			factory := &httpStreamFactory{handler: handler, captureBody: true, maxBodySize: 1024, activeGoroutines: 1}
			reader := io.NopCloser(terminalHTTPReader{strings.NewReader(input)})
			stream := createHTTPStream(reader, context.Background(), factory, gopacket.Flow{}, gopacket.Flow{}, strings.HasPrefix(input, "HTTP/"), "test")
			stream.run()
			require.Empty(t, handler.messages)
		})
	}
}

func TestHTTPWithoutBodyCaptureStillValidatesFraming(t *testing.T) {
	for _, tt := range []struct {
		input string
		valid bool
	}{
		{"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde", true},
		{"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc", false},
		{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n", true},
		{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc", false},
		{"HTTP/1.1 200 OK\r\n\r\nclose body", true},
		{"HTTP/1.1 204 No Content\r\n\r\n", true},
		{"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", true},
	} {
		t.Run(tt.input, func(t *testing.T) {
			handler := &integrityHTTPHandler{}
			factory := &httpStreamFactory{handler: handler, captureBody: false, activeGoroutines: 1}
			stream := createHTTPStream(io.NopCloser(strings.NewReader(tt.input)), context.Background(), factory, gopacket.Flow{}, gopacket.Flow{}, true, "test")
			stream.run()
			if !tt.valid {
				require.Empty(t, handler.messages)
				return
			}
			require.Len(t, handler.messages, 1)
			require.Empty(t, handler.messages[0].BodyPreview)
			require.False(t, handler.messages[0].BodyTruncated)
		})
	}
	for _, input := range []string{"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc", "HTTP/1.1 200 OK\r\n\r\nclose body"} {
		handler := &integrityHTTPHandler{}
		factory := &httpStreamFactory{handler: handler, captureBody: false, activeGoroutines: 1}
		stream := createHTTPStream(io.NopCloser(terminalHTTPReader{strings.NewReader(input)}), context.Background(), factory, gopacket.Flow{}, gopacket.Flow{}, true, "test")
		stream.run()
		require.Empty(t, handler.messages)
	}
}

func TestHTTPBodySizeRepresentabilityBeforeMutation(t *testing.T) {
	s := &HTTPStream{}
	maxInt := int(^uint(0) >> 1)
	total := maxInt - 1
	var body strings.Builder
	body.WriteString("kept")
	require.NoError(t, s.appendBody(&body, &total, 16, []byte("x")))
	require.Equal(t, maxInt, total)
	require.Equal(t, "keptx", body.String())
	require.ErrorContains(t, s.appendBody(&body, &total, 16, []byte("y")), "representable")
	require.Equal(t, maxInt, total)
	require.Equal(t, "keptx", body.String())
	// Disabled previews must enforce the same count without retaining payload.
	total = maxInt
	var discarded strings.Builder
	require.Error(t, s.appendBody(&discarded, &total, 0, []byte("x")))
	require.Empty(t, discarded.String())
}

func TestHTTPFixedAndChunkedReadersPropagateBodySizeOverflow(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		t.Run(map[bool]string{false: "fixed", true: "chunked"}[chunked], func(t *testing.T) {
			input := "x"
			if chunked {
				input = "1\r\nx\r\n0\r\n\r\n"
			}
			reader := newSafeHTTPReader(strings.NewReader(input), context.Background())
			defer reader.close()
			s := &HTTPStream{safeReader: reader}
			total := int(^uint(0) >> 1)
			var body strings.Builder
			var err error
			if chunked {
				err = s.readChunkedBody(&body, &total, 0)
			} else {
				err = s.readFixedBody(&body, &total, 0, 1)
			}
			require.ErrorContains(t, err, "representable")
			require.Equal(t, int(^uint(0)>>1), total)
			require.Empty(t, body.String())
		})
	}
}

func TestHTTPStreamRejectsAmbiguousFramingWithoutResynchronizing(t *testing.T) {
	for _, invalid := range []string{
		"POST /bad HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"POST /bad HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nxx",
		"POST /bad HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
		"POST /bad HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\n0\r\n\r\n",
		"POST /bad HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nHost: injected.test\r\n\r\n",
	} {
		t.Run(invalid, func(t *testing.T) {
			got := runIntegrityHTTP(t, invalid+"GET /smuggled HTTP/1.1\r\n\r\n", func(s *capture.TCPHalfStream) { s.ReassemblyComplete(nil) })
			require.Empty(t, got)
		})
	}
}

func TestHTTPStreamNoBodyResponseDoesNotConsumeNextResponse(t *testing.T) {
	input := "HTTP/1.1 304 Not Modified\r\nContent-Length: 999\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nend"
	got := runIntegrityHTTP(t, input, func(s *capture.TCPHalfStream) { s.ReassemblyComplete(nil) })
	require.Len(t, got, 2)
	require.Empty(t, got[0].BodyPreview)
	require.Equal(t, "end", got[1].BodyPreview)
}

func TestHTTPStreamTrailerCountBoundary(t *testing.T) {
	for _, count := range []int{99, 100, 101} {
		input := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + strings.Repeat("X-Trailer: value\r\n", count) + "\r\n"
		got := runIntegrityHTTP(t, input, func(s *capture.TCPHalfStream) { s.ReassemblyComplete(nil) })
		if count <= 100 {
			require.Len(t, got, 1)
		} else {
			require.Empty(t, got)
		}
	}
}
