//go:build cli || all

package http

import (
	"context"
	"errors"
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

type observerMessage struct {
	direction  reassembly.TCPFlowDirection
	begin, end int64
	path       string
}
type nativeObserver struct {
	mu                     sync.Mutex
	observed               int64
	messages               []observerMessage
	stopped, failed, ended int
	reject                 bool
	overlap                bool
	released               []int64
}

func (o *nativeObserver) ObserveHTTPStream(sg reassembly.ScatterGather, _ reassembly.AssemblerContext) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.reject {
		return errors.New("retention unavailable")
	}
	n, _ := sg.Lengths()
	o.observed += int64(n)
	return nil
}
func (o *nativeObserver) CompleteHTTPMessage(d reassembly.TCPFlowDirection, b, e int64, m *types.HTTPMetadata) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if e > o.observed {
		panic("message preceded capture ownership")
	}
	o.messages = append(o.messages, observerMessage{d, b, e, m.Path})
}
func (o *nativeObserver) StopHTTPDirection(reassembly.TCPFlowDirection, int64) {
	o.mu.Lock()
	o.stopped++
	o.mu.Unlock()
}
func (o *nativeObserver) FailHTTPStream() { o.mu.Lock(); o.failed++; o.mu.Unlock() }
func (o *nativeObserver) EndHTTPStream()  { o.mu.Lock(); o.ended++; o.mu.Unlock() }

func (o *nativeObserver) ReleaseHTTPMessage(_ reassembly.TCPFlowDirection, end int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.released = append(o.released, end)
}
func (o *nativeObserver) CompareHTTPRetainedOverlap(_ reassembly.TCPFlowDirection, _ reassembly.Sequence, _ []byte) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.overlap {
		return 1
	}
	return 0
}

type observerContext struct{ owner *nativeObserver }

func (c observerContext) HTTPStreamObserver() HTTPStreamObserver { return c.owner }
func (observerContext) GetCaptureInfo() gopacket.CaptureInfo {
	return gopacket.CaptureInfo{Timestamp: time.Unix(100, 0)}
}
func observerFeed(a *capture.TCPAssembler, o *nativeObserver, seq uint32, syn bool, payload string) {
	tcp := &layers.TCP{SrcPort: 12345, DstPort: 80, Seq: seq, SYN: syn, BaseLayer: layers.BaseLayer{Payload: []byte(payload)}}
	tcp.SetInternalPortsForTesting()
	a.AssembleWithContext(ownedHTTPNet, tcp, observerContext{o})
}
func TestHTTPNativeObserverOwnsCompleteMessageRanges(t *testing.T) {
	o := &nativeObserver{}
	f := NewHTTPStreamFactory(context.Background(), nil, HTTPStreamFactoryConfig{}).(*httpStreamFactory)
	a := capture.NewTCPAssembler(f)
	t.Cleanup(func() { a.FlushAll(); require.NoError(t, f.Shutdown()) })
	first := "POST /first HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-End: yes\r\n\r\n"
	second := "GET /second HTTP/1.1\r\nHost: example.test\r\n\r\n"
	split := len(first) - 7
	observerFeed(a, o, 100, true, first[:split])
	observerFeed(a, o, uint32(101+split), false, first[split:]+second)
	a.FlushAll()
	require.NoError(t, (&replayHTTPFactory{f}).Shutdown())
	o.mu.Lock()
	defer o.mu.Unlock()
	require.Equal(t, []observerMessage{{reassembly.TCPDirClientToServer, 0, int64(len(first)), "/first"}, {reassembly.TCPDirClientToServer, int64(len(first)), int64(len(first) + len(second)), "/second"}}, o.messages)
	require.Equal(t, []int64{int64(len(first)), int64(len(first) + len(second))}, o.released)
	require.Equal(t, 1, o.ended)
}
func TestHTTPNativeObserverRetentionFailureFencesPublication(t *testing.T) {
	o := &nativeObserver{reject: true}
	f := NewHTTPStreamFactory(context.Background(), nil, HTTPStreamFactoryConfig{}).(*httpStreamFactory)
	a := capture.NewTCPAssembler(f)
	observerFeed(a, o, 100, true, "GET /blocked HTTP/1.1\r\n\r\n")
	a.FlushAll()
	require.NoError(t, f.Shutdown())
	o.mu.Lock()
	defer o.mu.Unlock()
	require.Empty(t, o.messages)
	require.Positive(t, o.failed)
	require.Equal(t, 1, o.ended)
}
func TestHTTPNativeObserverShutdownWithoutEOFFinishesOwner(t *testing.T) {
	o := &nativeObserver{}
	f := NewHTTPStreamFactory(context.Background(), nil, HTTPStreamFactoryConfig{}).(*httpStreamFactory)
	a := capture.NewTCPAssembler(f)
	observerFeed(a, o, 100, true, "GET /partial HTTP/1.1\r\nHost: ex")
	require.NoError(t, f.Shutdown())
	a.FlushAll()
	require.NoError(t, f.Shutdown())
	o.mu.Lock()
	defer o.mu.Unlock()
	require.Empty(t, o.messages)
	require.Positive(t, o.failed)
	require.Equal(t, 1, o.ended)
}
func TestHTTPNativeObserverMalformedDirectionIsStopped(t *testing.T) {
	o := &nativeObserver{}
	f := NewHTTPStreamFactory(context.Background(), nil, HTTPStreamFactoryConfig{}).(*httpStreamFactory)
	a := capture.NewTCPAssembler(f)
	observerFeed(a, o, 100, true, "GET / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\nbody")
	a.FlushAll()
	require.NoError(t, (&replayHTTPFactory{f}).Shutdown())
	o.mu.Lock()
	defer o.mu.Unlock()
	require.Empty(t, o.messages)
	require.Positive(t, o.stopped)
	require.Equal(t, 1, o.ended)
}

func TestHTTPNativeObserverExternalOverlapFencesInterpretation(t *testing.T) {
	o := &nativeObserver{overlap: true}
	f := NewHTTPStreamFactory(context.Background(), nil, HTTPStreamFactoryConfig{}).(*httpStreamFactory)
	tcp := &layers.TCP{SrcPort: 12345, DstPort: 80}
	tcp.SetInternalPortsForTesting()
	native := f.New(ownedHTTPNet, tcp.TransportFlow(), tcp, observerContext{o}).(*nativeHTTPConnection)
	require.Equal(t, 1, native.CompareRetainedOverlap(reassembly.TCPDirClientToServer, 101, []byte("conflict")))
	require.False(t, native.control.Readable(false, 0))
	native.ReassemblyComplete(nil)
	require.NoError(t, f.Shutdown())
	o.mu.Lock()
	defer o.mu.Unlock()
	require.Positive(t, o.failed)
	require.Equal(t, 1, o.ended)
}
