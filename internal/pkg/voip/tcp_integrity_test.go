//go:build tap || all

package voip

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type integritySIPFactory struct {
	factory *sipStreamFactory
	streams []*bufferedSIPStream
}

func (f *integritySIPFactory) New(net, ports gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	stream := f.factory.New(net, ports, tcp, ac)
	if stream != nil {
		f.streams = append(f.streams, stream.(*bufferedSIPStream))
	}
	return stream
}

type integrityBlockedHandler struct {
	entered chan string
	release chan struct{}
	mu      sync.Mutex
	calls   []string
}

func (h *integrityBlockedHandler) HandleSIPMessage(_ []byte, id, _, _ string, _, _ gopacket.Flow) bool {
	h.mu.Lock()
	h.calls = append(h.calls, id)
	h.mu.Unlock()
	h.entered <- id
	<-h.release
	return true
}

func (h *integrityBlockedHandler) snapshot() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.calls...)
}

func TestSIPNativeConflictFencesQueuedWorkersBothDirections(t *testing.T) {
	for _, conflictReverse := range []bool{false, true} {
		t.Run(map[bool]string{false: "forward", true: "reverse"}[conflictReverse], func(t *testing.T) {
			handler := &integrityBlockedHandler{entered: make(chan string, 16), release: make(chan struct{})}
			cfg := DefaultConfig()
			cfg.MaxStreams = 1
			factory := NewSipStreamFactoryWithConfig(t.Context(), handler, *cfg, nil).(*sipStreamFactory)
			recording := &integritySIPFactory{factory: factory}
			assembler := reassembly.NewAssembler(reassembly.NewStreamPool(recording))
			assembler.RejectConflictingOverlaps = true
			var release sync.Once
			t.Cleanup(func() {
				release.Do(func() { close(handler.release) })
				assembler.FlushAll()
				require.NoError(t, factory.Shutdown())
				require.Zero(t, factory.GetActiveGoroutines())
			})
			net := testNetFlow(t, "10.0.0.1", "10.0.0.2")
			feed := func(reverse bool, seq uint32, flags string, payload []byte) {
				flow := net
				source, destination := layers.TCPPort(60421), layers.TCPPort(5060)
				if reverse {
					flow = flow.Reverse()
					source, destination = destination, source
				}
				tcp := &layers.TCP{SrcPort: source, DstPort: destination, Seq: seq, SYN: flags == "syn" || flags == "synack", ACK: flags == "ack" || flags == "synack", BaseLayer: layers.BaseLayer{Payload: payload}}
				tcp.SetInternalPortsForTesting()
				assembler.Assemble(flow, tcp)
			}
			feed(false, 100, "syn", nil)
			feed(true, 200, "synack", nil)
			first := sipDirectionMessage("INVITE sip:x@example.test SIP/2.0", "admitted-forward")
			response := sipDirectionMessage("SIP/2.0 200 OK", "admitted-reverse")
			feed(false, 101, "ack", first)
			feed(true, 201, "ack", response)
			for range 2 {
				select {
				case <-handler.entered:
				case <-time.After(time.Second):
					t.Fatal("both handlers must reach admission barrier")
				}
			}
			feed(false, 101+uint32(len(first)), "ack", sipDirectionMessage("OPTIONS sip:x@example.test SIP/2.0", "queued-forward"))
			feed(true, 201+uint32(len(response)), "ack", sipDirectionMessage("SIP/2.0 180 Ringing", "queued-reverse"))
			root := recording.streams[0]
			require.Len(t, root.dataChan, 1)
			require.Len(t, root.reverse.dataChan, 1)
			// Queue retained native bytes beyond a hole. The conflicting packet produces
			// no SG callback, so only the integrity observer can fence already queued SIP.
			feed(conflictReverse, 10000, "ack", []byte("retained"))
			before := GetTCPStreamMetrics().ConflictingOverlapAborts
			completed := make(chan struct{})
			go func() { feed(conflictReverse, 10000, "ack", []byte("Retained")); close(completed) }()
			select {
			case <-completed:
			case <-time.After(time.Second):
				t.Fatal("conflict callback waited for blocked handlers")
			}
			require.True(t, root.integrityFenced())
			require.True(t, root.reverse.integrityFenced())
			require.EqualValues(t, 1, GetTCPStreamMetrics().ConflictingOverlapAborts-before)
			require.Empty(t, root.dataChan)
			require.Empty(t, root.reverse.dataChan)
			for _, dir := range []reassembly.TCPFlowDirection{reassembly.TCPDirClientToServer, reassembly.TCPDirServerToClient} {
				root.ReassembledSG(&fakeScatterGather{dir: dir, data: sipDirectionMessage("OPTIONS sip:x@example.test SIP/2.0", "after-fault")}, nil)
			}
			// A second notification is idempotent and cannot count/reopen this generation.
			root.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.ConflictingOverlap})
			require.EqualValues(t, 1, GetTCPStreamMetrics().ConflictingOverlapAborts-before)
			release.Do(func() { close(handler.release) })
			waitFor(t, func() bool { return factory.GetActiveGoroutines() == 0 }, "both cancelled workers release the shared slot")
			require.ElementsMatch(t, []string{"admitted-forward", "admitted-reverse"}, handler.snapshot())
			require.False(t, root.rearm())
			require.False(t, root.reverse.rearm())
			root.processSipMessage(sipDirectionMessage("OPTIONS sip:x@example.test SIP/2.0", "late-parser"))
			require.Len(t, handler.snapshot(), 2)
			// A genuinely new initial SYN creates a fresh native generation and may
			// interpret clean SIP again, without reviving either old reader.
			feed(false, 30000, "syn", nil)
			feed(false, 30001, "ack", sipDirectionMessage("OPTIONS sip:x@example.test SIP/2.0", "new-generation"))
			select {
			case id := <-handler.entered:
				require.Equal(t, "new-generation", id)
			case <-time.After(time.Second):
				t.Fatal("new generation did not recover")
			}
			require.Len(t, recording.streams, 2)
			require.NotSame(t, root, recording.streams[1])
			require.False(t, recording.streams[1].integrityFenced())
			assembler.FlushAll()
			waitFor(t, func() bool { return factory.GetActiveGoroutines() == 0 }, "new generation releases one shared slot")
		})
	}
}

func TestSIPNativeIdenticalRetainedRetransmissionIsHarmless(t *testing.T) {
	handler := &directionMessageHandler{}
	cfg := DefaultConfig()
	factory := NewSipStreamFactoryWithConfig(t.Context(), handler, *cfg, nil).(*sipStreamFactory)
	recording := &integritySIPFactory{factory: factory}
	assembler := reassembly.NewAssembler(reassembly.NewStreamPool(recording))
	assembler.RejectConflictingOverlaps = true
	t.Cleanup(func() { assembler.FlushAll(); require.NoError(t, factory.Shutdown()) })
	flow := testNetFlow(t, "10.0.0.1", "10.0.0.2")
	feed := func(seq uint32, syn bool, payload []byte) {
		tcp := &layers.TCP{SrcPort: 60421, DstPort: 5060, Seq: seq, SYN: syn, BaseLayer: layers.BaseLayer{Payload: payload}}
		tcp.SetInternalPortsForTesting()
		assembler.Assemble(flow, tcp)
	}
	feed(100, true, nil)
	message := sipDirectionMessage("OPTIONS sip:x@example.test SIP/2.0", "identical")
	feed(111, false, message[10:])
	feed(111, false, message[10:])
	feed(101, false, message[:10])
	waitFor(t, func() bool { _, ok := handler.find("identical"); return ok }, "identical retained retransmission completes once")
	require.False(t, recording.streams[0].integrityFenced())
	handler.mu.Lock()
	require.Len(t, handler.messages, 1)
	handler.mu.Unlock()
}

func TestSIPIntegrityFenceDiscardsReaderStateAndPreservesGapRecovery(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	root := &bufferedSIPStream{ctx: ctx, cancel: cancel, dataChan: make(chan streamChunk, 1)}
	reader := &streamChunkReader{stream: root, current: []byte("pre-fault"), pending: &streamChunk{data: []byte("pending")}, spans: []streamCaptureSpan{{end: 9}}}
	root.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.SequenceGap, MissingBytes: 4})
	require.False(t, root.integrityFenced(), "recoverable gaps retain SG-skip framing semantics")
	root.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.ConflictingOverlap})
	_, err := reader.Read(make([]byte, 16))
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, reader.current)
	require.Nil(t, reader.pending)
	require.Nil(t, reader.spans)
	require.False(t, root.beginMessageHandoff())
	atomic.StoreInt32(&root.finished, 1)
	require.False(t, root.rearm())
}
