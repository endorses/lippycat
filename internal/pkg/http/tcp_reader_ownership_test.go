//go:build cli || all

package http

import (
	"context"
	"io"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type ownedHTTPMessage struct {
	metadata *types.HTTPMetadata
	session  string
	flow     gopacket.Flow
}
type ownedHTTPHandler struct {
	messages chan ownedHTTPMessage
	entered  chan struct{}
	unblock  chan struct{}
	once     sync.Once
}

func (h *ownedHTTPHandler) HandleHTTPMessage(m *types.HTTPMetadata, s string, f gopacket.Flow) {
	h.messages <- ownedHTTPMessage{m, s, f}
	if h.entered != nil {
		h.once.Do(func() { close(h.entered) })
		<-h.unblock
	}
}

var ownedHTTPNet = gopacket.NewFlow(layers.EndpointIPv4, []byte{10, 0, 0, 1}, []byte{10, 0, 0, 2})

func ownedHTTPFeed(a *capture.TCPAssembler, reverse bool, seq uint32, syn bool, data string) {
	net := ownedHTTPNet
	src, dst := layers.TCPPort(12345), layers.TCPPort(80)
	if reverse {
		net = net.Reverse()
		src, dst = dst, src
	}
	tcp := &layers.TCP{SrcPort: src, DstPort: dst, Seq: seq, SYN: syn, BaseLayer: layers.BaseLayer{Payload: []byte(data)}}
	tcp.SetInternalPortsForTesting()
	a.Assemble(net, tcp, time.Unix(100, 0))
}
func ownedHTTPFactory(t *testing.T, config HTTPStreamFactoryConfig, h *ownedHTTPHandler) (*httpStreamFactory, *capture.TCPAssembler) {
	t.Helper()
	f := NewHTTPStreamFactory(context.Background(), h, config).(*httpStreamFactory)
	a := capture.NewTCPAssembler(f)
	t.Cleanup(func() { a.FlushAll(); require.NoError(t, f.Shutdown()) })
	return f, a
}
func takeOwnedHTTP(t *testing.T, h *ownedHTTPHandler) ownedHTTPMessage {
	t.Helper()
	select {
	case m := <-h.messages:
		return m
	case <-time.After(time.Second):
		t.Fatal("HTTP handler did not receive message")
		return ownedHTTPMessage{}
	}
}
func onlyOwnedReader(t *testing.T, f *httpStreamFactory) *capture.TCPStreamReader {
	t.Helper()
	f.admissionMu.Lock()
	defer f.admissionMu.Unlock()
	require.Len(t, f.readers, 1)
	for r := range f.readers {
		return r
	}
	return nil
}

func TestHTTPNativeDirectionsStayIndependent(t *testing.T) {
	for _, serverFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "client_first", true: "server_first"}[serverFirst], func(t *testing.T) {
			h := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 4)}
			f, a := ownedHTTPFactory(t, HTTPStreamFactoryConfig{MaxGoroutines: 2}, h)
			prefix := "GET /req HTTP/1.1\r\nHost: ex"
			response := "HTTP/1.1 204 No Content\r\n\r\n"
			if serverFirst {
				ownedHTTPFeed(a, true, 500, true, response)
				ownedHTTPFeed(a, false, 100, false, prefix)
			} else {
				ownedHTTPFeed(a, false, 100, true, prefix)
				ownedHTTPFeed(a, true, 500, false, response)
			}
			reply := takeOwnedHTTP(t, h)
			require.Equal(t, "response", reply.metadata.Type)
			require.Equal(t, ownedHTTPNet.Reverse(), reply.flow)
			next := uint32(100 + len(prefix))
			if !serverFirst {
				next++
			}
			ownedHTTPFeed(a, false, next, false, "ample.test\r\n\r\n")
			request := takeOwnedHTTP(t, h)
			require.Equal(t, "request", request.metadata.Type)
			require.Equal(t, "example.test", request.metadata.Host)
			require.Equal(t, ownedHTTPNet, request.flow)
			require.Equal(t, reply.session, request.session)
			a.FlushAll()
			require.NoError(t, (&replayHTTPFactory{f}).Shutdown())
			require.Zero(t, f.GetActiveGoroutines())
		})
	}
}

func TestHTTPNativeRetainedParserConflictCannotPublish(t *testing.T) {
	for _, prefix := range []string{"GET /req HTTP/1.1\r\nHost: example.test\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\npreview", "HTTP/1.1 200 OK\r\n\r\nclose body"} {
		t.Run(prefix, func(t *testing.T) {
			h := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 4)}
			f, a := ownedHTTPFactory(t, HTTPStreamFactoryConfig{CaptureBody: true, MaxBodySize: 4}, h)
			reverse := strings.HasPrefix(prefix, "HTTP/")
			ownedHTTPFeed(a, reverse, 100, true, prefix)
			r := onlyOwnedReader(t, f)
			require.Eventually(t, func() bool { return r.DeliveredOffset() >= int64(len(prefix)) }, time.Second, time.Millisecond)
			changed := []byte(prefix)
			changed[0] = 'X'
			ownedHTTPFeed(a, reverse, 101, false, string(changed)+"\r\nnew suffix")
			require.True(t, r.IntegrityFailed())
			a.FlushAll()
			require.NoError(t, (&replayHTTPFactory{f}).Shutdown())
			require.Empty(t, h.messages)
			require.Equal(t, uint64(1), a.LimitStats().ConflictingOverlapEvents)
		})
	}
}

func TestHTTPNativeConfiguredWorkerLimitAndPermanentReverseRefusal(t *testing.T) {
	h := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 4)}
	f, a := ownedHTTPFactory(t, HTTPStreamFactoryConfig{MaxGoroutines: 1}, h)
	request := "GET /one HTTP/1.1\r\n\r\n"
	ownedHTTPFeed(a, false, 100, true, request)
	require.Equal(t, "request", takeOwnedHTTP(t, h).metadata.Type)
	ownedHTTPFeed(a, true, 900, false, "HTTP/1.1 204 No Content\r\n\r\n")
	require.Equal(t, int64(1), f.GetActiveGoroutines())
	ownedHTTPFeed(a, false, uint32(101+len(request)), false, "GET /two HTTP/1.1\r\n\r\n")
	require.Equal(t, "/two", takeOwnedHTTP(t, h).metadata.Path)
	a.FlushAll()
	require.NoError(t, (&replayHTTPFactory{f}).Shutdown())
	require.Empty(t, h.messages)
}

func TestHTTPFactoryConcurrentAdmissionCapAndShutdownJoin(t *testing.T) {
	h := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 1)}
	f := NewHTTPStreamFactory(context.Background(), h, HTTPStreamFactoryConfig{MaxGoroutines: 3}).(*httpStreamFactory)
	tcp := &layers.TCP{SrcPort: 12345, DstPort: 80}
	tcp.SetInternalPortsForTesting()
	ports := tcp.TransportFlow()
	var wg sync.WaitGroup
	admitted := make(chan reassembly.Stream, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); admitted <- f.New(ownedHTTPNet, ports, nil, nil) }()
	}
	wg.Wait()
	close(admitted)
	count := 0
	for stream := range admitted {
		if stream != nil {
			count++
		}
	}
	require.Equal(t, 3, count)
	require.Equal(t, int64(3), f.GetActiveGoroutines())
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); require.NoError(t, f.Shutdown()) }()
	}
	wg.Wait()
	require.Zero(t, f.GetActiveGoroutines())
	f.admissionMu.Lock()
	require.Empty(t, f.readers)
	f.admissionMu.Unlock()
	require.Nil(t, f.New(ownedHTTPNet, ports, nil, nil))
}

func TestHTTPAdmittedHandlerFinishesButLaterHandoffIsFenced(t *testing.T) {
	h := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 4), entered: make(chan struct{}), unblock: make(chan struct{})}
	f, a := ownedHTTPFactory(t, HTTPStreamFactoryConfig{}, h)
	first := "GET /first HTTP/1.1\r\n\r\n"
	pending := "GET /pending HTTP/1.1\r\nHost: kept"
	ownedHTTPFeed(a, false, 100, true, first+pending)
	takeOwnedHTTP(t, h)
	select {
	case <-h.entered:
	case <-time.After(time.Second):
		t.Fatal("handler not admitted")
	}
	r := onlyOwnedReader(t, f)
	ownedHTTPFeed(a, false, uint32(101+len(first)), false, "X"+pending[1:]+"\r\n\r\n")
	require.True(t, r.IntegrityFailed())
	close(h.unblock)
	a.FlushAll()
	require.NoError(t, (&replayHTTPFactory{f}).Shutdown())
	require.Empty(t, h.messages)
}

func TestHTTPHeaderByteLimitAndConsumedRepresentability(t *testing.T) {
	for _, input := range []string{"GET /" + strings.Repeat("x", 80) + " HTTP/1.1\r\n\r\n", "GET / HTTP/1.1\r\nX: " + strings.Repeat("x", 80) + "\r\n\r\n", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: " + strings.Repeat("x", 80) + "\r\n\r\n"} {
		h := &integrityHTTPHandler{}
		factory := &httpStreamFactory{handler: h, maxHeaderBytes: 64, activeGoroutines: 1}
		s := createHTTPStream(io.NopCloser(strings.NewReader(input)), context.Background(), factory, gopacket.Flow{}, gopacket.Flow{}, strings.HasPrefix(input, "HTTP/"), "test")
		s.run()
		require.Empty(t, h.messages)
	}
	sr := newSafeHTTPReader(strings.NewReader("xx"), context.Background())
	defer sr.close()
	sr.consumed = math.MaxInt64 - 1
	_, err := sr.Read(make([]byte, 2))
	require.ErrorContains(t, err, "representable")
	require.Equal(t, int64(math.MaxInt64-1), sr.consumed)
}

func TestHTTPSafeReaderCancellationJoinsBlockedSource(t *testing.T) {
	pr, pw := io.Pipe()
	defer pw.Close()
	ctx, cancel := context.WithCancel(context.Background())
	sr := newSafeHTTPReader(pr, ctx)
	cancel()
	sr.close()
	select {
	case <-sr.copyDone:
	default:
		t.Fatal("copy reader still alive")
	}
	select {
	case <-sr.watchDone:
	default:
		t.Fatal("cancellation watcher still alive")
	}
}

type directHTTPReaderFactory struct {
	connection *capture.TCPStreamConnection
	reader     *capture.TCPStreamReader
}

func (f *directHTTPReaderFactory) New(gopacket.Flow, gopacket.Flow, *layers.TCP, reassembly.AssemblerContext) reassembly.Stream {
	f.connection = capture.NewTCPStreamConnection(func(c *capture.TCPStreamConnection, d reassembly.TCPFlowDirection) bool {
		f.reader = c.NewHalf(d)
		return true
	})
	return f.connection
}

func TestHTTPBodyOwnershipReleasesDiscardedBytesAndChunkFraming(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		for _, probe := range []string{"preview", "lookahead"} {
			t.Run(map[bool]string{false: "fixed", true: "chunked"}[chunked]+"/"+probe, func(t *testing.T) {
				f := &directHTTPReaderFactory{}
				a := capture.NewTCPAssembler(f)
				wire := "ABCDEFGHNEXT"
				if chunked {
					wire = "8\r\nABCDEFGH\r\n0\r\nX: y\r\n\r\nNEXT"
				}
				ownedHTTPFeed(a, false, 100, true, wire)
				sr := newSafeHTTPReader(f.reader, context.Background())
				defer sr.close()
				s := &HTTPStream{safeReader: sr, ownership: f.reader}
				var preview strings.Builder
				total := 0
				var err error
				if chunked {
					err = s.readChunkedBody(&preview, &total, 2)
				} else {
					err = s.readFixedBody(&preview, &total, 2, 8)
				}
				require.NoError(t, err)
				require.Equal(t, "AB", preview.String())
				require.Equal(t, 8, total)
				discarded := strings.Index(wire, "CDEFGH")
				require.Zero(t, f.connection.CompareRetainedOverlap(reassembly.TCPDirClientToServer, reassembly.Sequence(101+discarded), []byte("xxxxxx")))
				if chunked {
					for _, part := range []string{"8\r\n", "\r\n0\r\nX: y\r\n\r\n"} {
						at := strings.Index(wire, part)
						require.Zero(t, f.connection.CompareRetainedOverlap(reassembly.TCPDirClientToServer, reassembly.Sequence(101+at), []byte(strings.Repeat("x", len(part)))))
					}
				}
				retained := strings.Index(wire, "AB")
				if probe == "lookahead" {
					retained = strings.Index(wire, "NEXT")
				}
				require.Equal(t, 2, f.connection.CompareRetainedOverlap(reassembly.TCPDirClientToServer, reassembly.Sequence(101+retained), []byte("xx")))
				f.connection.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.ConflictingOverlap})
				a.FlushAll()
			})
		}
	}
}

func TestHTTPHeaderBudgetIncludesStartHeadersAndTrailers(t *testing.T) {
	valid := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: y\r\n\r\n"
	// Chunk framing is discarded separately; metadata framing consumes one
	// combined budget even when trailers are individually short.
	metadataBytes := len("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nX: y\r\n\r\n")
	for _, limit := range []int{metadataBytes - 1, metadataBytes} {
		h := &integrityHTTPHandler{}
		f := &httpStreamFactory{handler: h, maxHeaderBytes: limit, activeGoroutines: 1}
		s := createHTTPStream(io.NopCloser(strings.NewReader(valid)), context.Background(), f, gopacket.Flow{}, gopacket.Flow{}, true, "test")
		s.run()
		if limit == metadataBytes {
			require.Len(t, h.messages, 1)
		} else {
			require.Empty(t, h.messages)
		}
	}
}

func TestHTTPNativePreviewAndNormalizedHeaderKeepOriginalWireBytes(t *testing.T) {
	for _, tc := range []struct {
		name, prefix string
		reverse      bool
		mutate       int
	}{
		{"normalized_header", "GET /req HTTP/1.1\r\nhOsT: ExAmPlE.test\r\n", false, len("GET /req HTTP/1.1\r\n")},
		{"fixed_body_preview", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\npreview", true, len("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n")},
		{"close_body_preview", "HTTP/1.1 200 OK\r\n\r\npreview", true, len("HTTP/1.1 200 OK\r\n\r\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 4)}
			f, a := ownedHTTPFactory(t, HTTPStreamFactoryConfig{CaptureBody: true, MaxBodySize: 4}, h)
			ownedHTTPFeed(a, tc.reverse, 100, true, tc.prefix)
			r := onlyOwnedReader(t, f)
			require.Eventually(t, func() bool { return r.DeliveredOffset() >= int64(len(tc.prefix)) }, time.Second, time.Millisecond)
			changed := []byte(tc.prefix)
			// Changing a header field's case preserves normalized meaning, but the raw
			// retransmitted wire bytes must still agree. Body mutations hit the retained
			// preview itself rather than the separately discarded streaming tail.
			changed[tc.mutate] ^= 0x20
			ownedHTTPFeed(a, tc.reverse, 101, false, string(changed)+"\r\nnewtail")
			require.True(t, r.IntegrityFailed())
			a.FlushAll()
			require.NoError(t, (&replayHTTPFactory{f}).Shutdown())
			require.Empty(t, h.messages)
			require.Equal(t, uint64(1), a.LimitStats().ConflictingOverlapBytes)
		})
	}
}

func TestHTTPNativeIdenticalRetransmitWithNewTailCompletesOnce(t *testing.T) {
	for _, tc := range []struct {
		prefix, tail string
		reverse      bool
	}{
		{"GET /req HTTP/1.1\r\nhOsT: ExAmPlE.test\r\n", "\r\n", false},
		{"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\npre", "view", true},
	} {
		h := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 4)}
		f, a := ownedHTTPFactory(t, HTTPStreamFactoryConfig{CaptureBody: true, MaxBodySize: 4}, h)
		ownedHTTPFeed(a, tc.reverse, 100, true, tc.prefix)
		r := onlyOwnedReader(t, f)
		require.Eventually(t, func() bool { return r.DeliveredOffset() >= int64(len(tc.prefix)) }, time.Second, time.Millisecond)
		ownedHTTPFeed(a, tc.reverse, 101, false, tc.prefix+tc.tail)
		m := takeOwnedHTTP(t, h)
		if tc.reverse {
			require.Equal(t, "prev", m.metadata.BodyPreview)
			require.Equal(t, 7, m.metadata.BodySize)
		} else {
			require.Equal(t, "ExAmPlE.test", m.metadata.Host)
		}
		a.FlushAll()
		require.NoError(t, (&replayHTTPFactory{f}).Shutdown())
		require.Empty(t, h.messages)
		require.Zero(t, a.LimitStats().ConflictingOverlapEvents)
	}
}

func TestHTTPFactoryAdmissionRacingShutdown(t *testing.T) {
	h := &ownedHTTPHandler{messages: make(chan ownedHTTPMessage, 1)}
	f := NewHTTPStreamFactory(context.Background(), h, HTTPStreamFactoryConfig{MaxGoroutines: 3}).(*httpStreamFactory)
	tcp := &layers.TCP{SrcPort: 12345, DstPort: 80}
	tcp.SetInternalPortsForTesting()
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); <-start; f.New(ownedHTTPNet, tcp.TransportFlow(), nil, nil) }()
	}
	wg.Add(1)
	go func() { defer wg.Done(); <-start; require.NoError(t, f.Shutdown()) }()
	close(start)
	wg.Wait()
	require.Zero(t, f.GetActiveGoroutines())
	f.admissionMu.Lock()
	require.Empty(t, f.readers)
	f.admissionMu.Unlock()
}
