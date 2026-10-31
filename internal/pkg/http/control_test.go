//go:build cli || hunter || processor || tap || tui || all

package http

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type controlTestFactory struct {
	c            *Control
	err          error
	budget       int
	forceNoStart bool
}

func (f *controlTestFactory) New(gopacket.Flow, gopacket.Flow, *layers.TCP, reassembly.AssemblerContext) reassembly.Stream {
	return &controlTestStream{f}
}

type controlTestStream struct{ f *controlTestFactory }

func (s *controlTestStream) Accept(_ *layers.TCP, _ gopacket.CaptureInfo, _ reassembly.TCPFlowDirection, _ reassembly.Sequence, start *bool, _ reassembly.AssemblerContext) bool {
	if !s.f.forceNoStart {
		*start = true
	}
	return true
}
func (s *controlTestStream) ReassembledSG(sg reassembly.ScatterGather, _ reassembly.AssemblerContext) {
	if s.f.budget > 0 {
		s.f.err = s.f.c.ObserveWithBudget(sg, s.f.budget)
	} else {
		s.f.err = s.f.c.Observe(sg)
	}
}
func (s *controlTestStream) ReassemblyComplete(reassembly.AssemblerContext) bool { return true }

type controlHarness struct {
	t         *testing.T
	c         *Control
	f         *controlTestFactory
	a         *capture.TCPAssembler
	next      [2]uint32
	offset    [2]int64
	at        time.Time
	ancillary []any
	midstream bool
}

func newControlHarness(t *testing.T, limit int) *controlHarness {
	t.Helper()
	c := NewControl(limit, false)
	f := &controlTestFactory{c: c}
	a := capture.NewTCPAssembler(f)
	t.Cleanup(func() { a.FlushAll(); c.Fail() })
	return &controlHarness{t: t, c: c, f: f, a: a, next: [2]uint32{100, 900}, at: time.Unix(100, 0)}
}
func (h *controlHarness) feed(server bool, text string) int64 {
	h.t.Helper()
	i := 0
	if server {
		i = 1
	}
	src, dst := layers.TCPPort(40000), layers.TCPPort(80)
	network := gopacket.NewFlow(layers.EndpointIPv4, net.IPv4(192, 0, 2, 1).To4(), net.IPv4(192, 0, 2, 2).To4())
	if server {
		src, dst = dst, src
		network = network.Reverse()
	}
	syn := !h.midstream && !server && h.offset[0] == 0 && h.offset[1] == 0
	tcp := &layers.TCP{SrcPort: src, DstPort: dst, Seq: h.next[i], SYN: syn, ACK: !syn, BaseLayer: layers.BaseLayer{Payload: []byte(text)}}
	tcp.SetInternalPortsForTesting()
	h.a.AssembleCaptureInfo(network, tcp, gopacket.CaptureInfo{Timestamp: h.at, AncillaryData: h.ancillary})
	h.next[i] += uint32(len(text))
	if syn {
		h.next[i]++
	}
	h.offset[i] += int64(len(text))
	return h.offset[i]
}
func TestHTTPControlHEADInformationalAndFinalQueue(t *testing.T) {
	h := newControlHarness(t, DefaultMaxHeaderBytes)
	first := h.feed(false, "HEAD /one?q=1 HTTP/1.1\r\nHost: first.test\r\n\r\n")
	second := h.feed(false, "GET /two HTTP/1.1\r\nHost: second.test\r\n\r\n")
	h.at = h.at.Add(25 * time.Millisecond)
	for _, status := range []string{"100 Continue", "103 Early Hints"} {
		end := h.feed(true, "HTTP/1.1 "+status+"\r\n\r\n")
		require.NoError(t, h.f.err)
		d, ok := h.c.Decision(true, end)
		require.True(t, ok)
		require.Equal(t, "HEAD", d.RequestMethod)
		require.Equal(t, BodyNone, d.Plan.Kind)
		h.c.Complete(true, end)
	}
	final := h.feed(true, "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n")
	d, ok := h.c.Decision(true, final)
	require.True(t, ok)
	require.Equal(t, BodyNone, d.Plan.Kind)
	m := &types.HTTPMetadata{IsServer: true}
	d.ApplyMetadata(m)
	require.Equal(t, "HEAD", m.Method)
	require.Equal(t, "first.test", m.Host)
	require.Equal(t, "/one", m.Path)
	require.Equal(t, "q=1", m.QueryString)
	require.EqualValues(t, 25, m.RequestResponseTimeMs)
	last := h.feed(true, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	d, ok = h.c.Decision(true, last)
	require.True(t, ok)
	require.Equal(t, "GET", d.RequestMethod)
	h.c.Complete(false, first)
	h.c.Complete(false, second)
	h.c.Complete(true, final)
	h.c.Complete(true, last)
	require.Zero(t, h.c.RetainedBytes())
}
func TestHTTPControlResponseFirstByteCannotAcquireLaterRequest(t *testing.T) {
	h := newControlHarness(t, DefaultMaxHeaderBytes)
	h.feed(false, "GET /bootstrap HTTP/1.1\r\n\r\n")
	initial := h.feed(true, "HTTP/1.1 204 No Content\r\n\r\n")
	h.c.Complete(true, initial)
	h.feed(true, "HTTP/1.1 200 OK\r\n")
	h.feed(false, "HEAD /later HTTP/1.1\r\n\r\n")
	end := h.feed(true, "Content-Length: 3\r\n\r\nabc")
	d, ok := h.c.Decision(true, end-3)
	require.True(t, ok)
	require.False(t, d.Associated)
	require.Equal(t, BodyFixed, d.Plan.Kind)
	next := h.feed(true, "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n")
	d, ok = h.c.Decision(true, next)
	require.True(t, ok)
	require.Equal(t, "HEAD", d.RequestMethod)
	require.Equal(t, BodyNone, d.Plan.Kind)
}
func TestHTTPControlCONNECTDeferredDenialAndOpaqueSuccess(t *testing.T) {
	for _, success := range []bool{false, true} {
		t.Run(map[bool]string{false: "denied", true: "accepted"}[success], func(t *testing.T) {
			h := newControlHarness(t, DefaultMaxHeaderBytes)
			request := h.feed(false, "CONNECT target.test:443 HTTP/1.1\r\nHost: target.test\r\n\r\n")
			require.False(t, h.c.Readable(false, request))
			next := h.feed(false, "GET /deferred HTTP/1.1\r\nHost: next.test\r\n\r\n")
			_, ok := h.c.Decision(false, next)
			require.False(t, ok)
			status := "403 Forbidden"
			if success {
				status = "200 Connection Established"
			}
			end := h.feed(true, "HTTP/1.1 "+status+"\r\nContent-Length: 0\r\n\r\n")
			require.NoError(t, h.f.err)
			d, ok := h.c.Decision(true, end)
			require.True(t, ok)
			if success {
				require.Equal(t, BodyTunnel, d.Plan.Kind)
				require.False(t, h.c.Readable(false, request))
				require.False(t, h.c.Readable(true, end))
				_, ok = h.c.Decision(false, next)
				require.False(t, ok)
			} else {
				require.True(t, h.c.Readable(false, request))
				_, ok = h.c.Decision(false, next)
				require.True(t, ok)
			}
		})
	}
}
func TestHTTPControlUpgrade101AndTerminalWake(t *testing.T) {
	h := newControlHarness(t, DefaultMaxHeaderBytes)
	end := h.feed(false, "GET /upgrade HTTP/1.1\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n")
	require.False(t, h.c.Readable(false, end))
	reply := h.feed(true, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	require.False(t, h.c.Readable(false, end))
	require.False(t, h.c.Readable(true, reply))
	require.True(t, h.c.Admit(true, reply, func() bool { return true }))
	h2 := newControlHarness(t, DefaultMaxHeaderBytes)
	pending := h2.feed(false, "CONNECT target:443 HTTP/1.1\r\n\r\n")
	done := make(chan bool, 1)
	go func() { done <- h2.c.WaitReadable(context.Background(), false, pending) }()
	h2.c.End()
	select {
	case allowed := <-done:
		require.False(t, allowed)
	case <-time.After(time.Second):
		t.Fatal("terminal did not wake control waiter")
	}
	_, ok := h2.c.Decision(false, pending)
	require.True(t, ok)
	h2.c.Complete(false, pending)
	require.Zero(t, h2.c.RetainedBytes())
}
func TestHTTPControlRawRequestAuthorityAndWorkerAcknowledgments(t *testing.T) {
	h := newControlHarness(t, DefaultMaxHeaderBytes)
	request := "HEAD /one HTTP/1.1\r\nhOsT: first.test\r\n\r\n"
	end := h.feed(false, request)
	h.c.Complete(false, end)
	require.True(t, h.c.RangeHeld(false, 0, end))
	require.Positive(t, h.c.RetainedBytes())
	require.Zero(t, h.c.CompareRetainedOverlap(reassembly.TCPDirClientToServer, 101, []byte(request)))
	response := h.feed(true, "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n")
	require.Positive(t, h.c.RetainedBytes())
	h.c.Complete(true, response)
	require.Zero(t, h.c.RetainedBytes())
	require.Zero(t, h.c.CompareRetainedOverlap(reassembly.TCPDirClientToServer, 101, []byte(strings.Repeat("X", len(request)))))
	h2 := newControlHarness(t, DefaultMaxHeaderBytes)
	r := h2.feed(false, request)
	h2.c.Complete(false, r)
	require.Equal(t, 1, h2.c.CompareRetainedOverlap(reassembly.TCPDirClientToServer, 101, append([]byte{'X'}, []byte(request[1:])...)))
	require.False(t, h2.c.Admit(false, r, func() bool { t.Fatal("handoff after conflict"); return true }))
	require.Zero(t, h2.c.RetainedBytes())
}
func TestHTTPControlStreamingBodiesBoundsAndDirectionalFailures(t *testing.T) {
	h := newControlHarness(t, 4096)
	header := h.feed(false, "POST /body HTTP/1.1\r\nContent-Length: 1048576\r\n\r\n")
	baseline := h.c.RetainedBytes()
	for i := 0; i < 256; i++ {
		h.feed(false, strings.Repeat("x", 4096))
		require.NoError(t, h.f.err)
		require.Equal(t, baseline, h.c.RetainedBytes())
	}
	next := h.feed(false, "HEAD /next HTTP/1.1\r\n\r\n")
	_, ok := h.c.Decision(false, next)
	require.True(t, ok)
	h.c.Complete(false, header)
	bad := newControlHarness(t, 4096)
	bad.feed(false, "GET /bad HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n")
	require.NoError(t, bad.f.err)
	require.True(t, bad.c.DirectionStopped(false))
	reply := bad.feed(true, "HTTP/1.1 204 No Content\r\n\r\n")
	require.NoError(t, bad.f.err)
	_, ok = bad.c.Decision(true, reply)
	require.True(t, ok)
	tight := newControlHarness(t, 128)
	tight.feed(false, "GET /limited HTTP/1.1\r\n\r\n")
	require.Error(t, tight.f.err)
	require.Zero(t, tight.c.RetainedBytes())
	shared := newControlHarness(t, 4096)
	shared.f.budget = 64
	shared.feed(false, "GET /limited HTTP/1.1\r\n\r\n")
	require.Error(t, shared.f.err)
	require.Zero(t, shared.c.RetainedBytes())
}

func TestHTTPControlChunkedBoundariesAndPrematureEOF(t *testing.T) {
	h := newControlHarness(t, 4096)
	header := h.feed(false, "POST /upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
	for _, part := range []string{"3;name=token\r\n", "GET", "\r\n", "0\r\n", "X: value\r\n", "\r\n"} {
		h.feed(false, part)
		require.NoError(t, h.f.err)
	}
	next := h.feed(false, "HEAD /real HTTP/1.1\r\n\r\n")
	d, ok := h.c.Decision(false, next)
	require.True(t, ok)
	require.Equal(t, "HEAD", d.RequestMethod)
	firstResponse := h.feed(true, "HTTP/1.1 204 No Content\r\n\r\n")
	h.c.Complete(false, header)
	h.c.Complete(true, firstResponse)
	secondResponse := h.feed(true, "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n")
	d, ok = h.c.Decision(true, secondResponse)
	require.True(t, ok)
	require.Equal(t, BodyNone, d.Plan.Kind)
	h.c.Complete(false, next)
	h.c.Complete(true, secondResponse)
	require.Zero(t, h.c.RetainedBytes())
	for _, tail := range []string{"Content-Length: 10\r\n\r\nshort", "Transfer-Encoding: chunked\r\n\r\n5\r\nx"} {
		p := newControlHarness(t, 4096)
		request := p.feed(false, "GET /one HTTP/1.1\r\n\r\n")
		p.c.Complete(false, request)
		p.feed(true, "HTTP/1.1 200 OK\r\n"+tail)
		p.c.End()
		require.True(t, p.c.DirectionStopped(true))
		require.Zero(t, p.c.RetainedBytes())
	}
}

func TestHTTPControlDeferredTimestampAndUpgradeRequestBody(t *testing.T) {
	h := newControlHarness(t, DefaultMaxHeaderBytes)
	connect := h.feed(false, "CONNECT target:443 HTTP/1.1\r\n\r\n")
	h.at = h.at.Add(10 * time.Millisecond)
	next := h.feed(false, "GET /deferred HTTP/1.1\r\n\r\n")
	h.at = h.at.Add(10 * time.Millisecond)
	rejected := h.feed(true, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
	h.c.Complete(false, connect)
	h.c.Complete(true, rejected)
	reply := h.feed(true, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	d, ok := h.c.Decision(true, reply)
	require.True(t, ok)
	require.Equal(t, "GET", d.RequestMethod)
	require.Equal(t, time.Unix(100, 0).Add(10*time.Millisecond), d.Request.Timestamp)
	h.c.Complete(false, next)
	h.c.Complete(true, reply)
	require.Zero(t, h.c.RetainedBytes())
	for _, completeBody := range []bool{false, true} {
		t.Run(map[bool]string{false: "premature", true: "complete"}[completeBody], func(t *testing.T) {
			p := newControlHarness(t, 4096)
			header := p.feed(false, "GET /upgrade HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 4\r\n\r\n")
			if completeBody {
				p.feed(false, "body")
			}
			p.feed(true, "HTTP/1.1 101 Switching Protocols\r\n\r\n")
			require.Equal(t, completeBody, p.c.Admit(false, header, func() bool { return true }))
		})
	}
}

func TestHTTPControlServerFirstRoleAndZeroOrNegativeRTT(t *testing.T) {
	h := newControlHarness(t, 4096)
	h.c = NewControl(4096, true)
	h.f.c = h.c
	server := h.feed(true, "HTTP/1.1 204 No Content\r\n\r\n")
	d, ok := h.c.Decision(true, server)
	require.True(t, ok)
	require.False(t, d.Associated)
	request := h.feed(false, "HEAD /one HTTP/1.1\r\n\r\n")
	h.at = h.at.Add(-time.Second)
	reply := h.feed(true, "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n")
	d, ok = h.c.Decision(true, reply)
	require.True(t, ok)
	require.Equal(t, BodyNone, d.Plan.Kind)
	m := &types.HTTPMetadata{IsServer: true}
	d.ApplyMetadata(m)
	require.Zero(t, m.RequestResponseTimeMs)
	h.c.Complete(true, server)
	h.c.Complete(false, request)
	h.c.Complete(true, reply)
	require.Zero(t, h.c.RetainedBytes())
}

func TestHTTPControlParseProjectionIsReservedBeforeValidation(t *testing.T) {
	raw := []byte("GET /one HTTP/1.1\r\nHost: example.test\r\n\r\n")
	size, ok := controlParseBytes(raw)
	require.True(t, ok)
	require.Positive(t, size)
	require.Zero(t, testing.AllocsPerRun(100, func() { _, _ = controlParseBytes(raw) }))
	h := newControlHarness(t, size)
	// The projected scratch alone fits, while raw authority plus projection does
	// not. Rejection precedes ParseHead and any message/identity allocation.
	h.feed(false, string(raw))
	require.ErrorContains(t, h.f.err, "metadata limit")
	require.Zero(t, h.c.RetainedBytes())
	require.Nil(t, h.c.messages)
	require.Nil(t, h.c.requests)
	malformed := newControlHarness(t, DefaultMaxHeaderBytes)
	malformed.feed(false, "GET / HTTP/1.1\r\n"+strings.Repeat("X: y\r\n", 101)+"\r\n")
	require.NoError(t, malformed.f.err)
	require.True(t, malformed.c.DirectionStopped(false))
}

func TestHTTPControlHeaderLimitIsIndependentOfMetadataReservation(t *testing.T) {
	for _, large := range []bool{false, true} {
		t.Run(map[bool]string{false: "short", true: "too_long"}[large], func(t *testing.T) {
			h := newControlHarness(t, DefaultMaxHeaderBytes)
			h.c = NewControlWithHeaderLimit(DefaultMaxHeaderBytes, 64, false)
			h.f.c = h.c
			request := "GET / HTTP/1.1\r\n\r\n"
			if large {
				request = "GET /" + strings.Repeat("x", 64) + " HTTP/1.1\r\n\r\n"
			}
			end := h.feed(false, request)
			require.NoError(t, h.f.err)
			_, ok := h.c.Decision(false, end)
			require.Equal(t, !large, ok)
			require.Equal(t, large, h.c.DirectionStopped(false))
		})
	}
}

type controlTestProvenance struct{ partial, filtered bool }

func (p controlTestProvenance) HTTPControlFlags() (bool, bool) { return p.partial, p.filtered }

func TestHTTPControlCapturedRequestFlagsSurviveSplitHeaders(t *testing.T) {
	h := newControlHarness(t, DefaultMaxHeaderBytes)
	h.ancillary = []any{controlTestProvenance{partial: true}, "unrelated"}
	h.feed(false, "HEAD /marked HTTP/1.1\r\nHo")
	h.ancillary = []any{controlTestProvenance{filtered: true}}
	request := h.feed(false, "st: marked.test\r\n\r\n")
	h.ancillary = nil
	reply := h.feed(true, "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n")
	d, ok := h.c.Decision(true, reply)
	require.True(t, ok)
	require.True(t, d.Request.Partial)
	require.True(t, d.Request.Filtered)
	h.c.Complete(false, request)
	h.c.Complete(true, reply)
	clean := h.feed(false, "HEAD /clean HTTP/1.1\r\n\r\n")
	response := h.feed(true, "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n")
	d, ok = h.c.Decision(true, response)
	require.True(t, ok)
	require.False(t, d.Request.Partial)
	require.False(t, d.Request.Filtered)
	h.c.Complete(false, clean)
	h.c.Complete(true, response)
	require.Zero(t, h.c.RetainedBytes())
}

func TestHTTPControlDeferredRequestKeepsOriginalFlags(t *testing.T) {
	h := newControlHarness(t, DefaultMaxHeaderBytes)
	connect := h.feed(false, "CONNECT target:443 HTTP/1.1\r\n\r\n")
	h.ancillary = []any{controlTestProvenance{partial: true}}
	h.feed(false, "HEAD /deferred HTTP/1.1\r\nHo")
	h.ancillary = []any{controlTestProvenance{filtered: true}}
	next := h.feed(false, "st: deferred.test\r\n\r\n")
	h.ancillary = nil
	denied := h.feed(true, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
	h.c.Complete(false, connect)
	h.c.Complete(true, denied)
	reply := h.feed(true, "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n")
	d, ok := h.c.Decision(true, reply)
	require.True(t, ok)
	require.Equal(t, "HEAD", d.RequestMethod)
	require.Equal(t, "deferred.test", d.Request.Host)
	require.True(t, d.Request.Partial)
	require.True(t, d.Request.Filtered)
	h.c.Complete(false, next)
	h.c.Complete(true, reply)
	require.Zero(t, h.c.RetainedBytes())
}

func TestHTTPControlMidstreamPartialMarkPersistsWithoutAncillaryProvider(t *testing.T) {
	h := newControlHarness(t, DefaultMaxHeaderBytes)
	h.midstream = true
	h.f.forceNoStart = true
	// A one-page queue flush delivers the initial missing-SYN prefix with the
	// native negative skip marker, without ending the connection. Later contiguous
	// headers must preserve that partial observation status too.
	h.a = capture.NewTCPAssemblerWithLimits(h.f, 1, 1)
	t.Cleanup(func() { h.a.FlushAll() })
	for i := 0; i < 2; i++ {
		request := h.feed(false, "HEAD /midstream HTTP/1.1\r\n\r\n")
		reply := h.feed(true, "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n")
		d, ok := h.c.Decision(true, reply)
		require.True(t, ok)
		require.True(t, d.Request.Partial)
		require.False(t, d.Request.Filtered)
		h.c.Complete(false, request)
		h.c.Complete(true, reply)
	}
	require.Zero(t, h.c.RetainedBytes())
}
