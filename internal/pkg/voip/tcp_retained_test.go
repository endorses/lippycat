//go:build tap || all

package voip

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func sipRetainedSnapshot(s *bufferedSIPStream) string {
	root := s.connection()
	root.retainedMu.Lock()
	defer root.retainedMu.Unlock()
	var b strings.Builder
	for _, span := range s.retained {
		b.Write(span.data)
	}
	return b.String()
}

func queueOwnedSIP(t *testing.T, s *bufferedSIPStream, data []byte, sequence reassembly.Sequence, gap streamGap, policy uint64) {
	t.Helper()
	begin := s.retainedNext
	s.retainedNext += int64(len(data))
	s.retained = append(s.retained, sipRetainedRange{begin: begin, end: s.retainedNext, sequence: sequence, data: data})
	s.dataChan <- streamChunk{begin: begin, data: data, gap: gap, spans: []streamCaptureSpan{{end: len(data), source: pipeline.SourceProvenance{CapturePolicyGeneration: policy}}}}
}

func TestSIPRetainedOwnershipReleasesRawReplayAndGapPrefixes(t *testing.T) {
	for _, mode := range []string{"normalization", "embedded-cr", "transport-gap", "capture-policy"} {
		t.Run(mode, func(t *testing.T) {
			handler := &integrityBlockedHandler{entered: make(chan string, 4), release: make(chan struct{})}
			s, cancel := newResyncTestStream(t, handler)
			s.dataChan = make(chan streamChunk, 4)
			recovered := sipDirectionMessage("OPTIONS sip:x@example.test SIP/2.0", "recovered")
			tail := []byte("INVITE sip:pending@example.test SIP/2.0\r\nCall-ID: incomplete")
			switch mode {
			case "normalization":
				// Accepted LF framing is normalized in the parsed start line. Raw-byte
				// release must use consumed source length, not normalized message length.
				raw := bytes.ReplaceAll(recovered, []byte("\r\n"), []byte("\n"))
				raw = append([]byte("discarded\r\n\r\n\r\n"), raw...)
				queueOwnedSIP(t, s, append(raw, tail...), reassembly.Sequence(0xfffffff0), streamGap{}, 1)
			case "embedded-cr":
				raw := append([]byte("INVITE sip:a@example.test SIP/2.0\r\nX: damaged\r"), recovered...)
				queueOwnedSIP(t, s, append(raw, tail...), 100, streamGap{}, 1)
			case "transport-gap", "capture-policy":
				prefix := []byte("INVITE sip:a@example.test SIP/2.0\r\nCall-ID: pre-gap")
				queueOwnedSIP(t, s, prefix, 100, streamGap{}, 1)
				gap, policy := streamGap{}, uint64(2)
				if mode == "transport-gap" {
					gap = streamGap{reason: streamGapReassembly, missingBytes: 17}
					policy = 1
				}
				queueOwnedSIP(t, s, append(recovered, tail...), 1000, gap, policy)
			}
			close(s.dataChan)
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.processSIPFromReader(&streamChunkReader{stream: s, state: TCPStateOpening})
			}()
			select {
			case id := <-handler.entered:
				require.Equal(t, "recovered", id)
			case <-time.After(time.Second):
				t.Fatal("recovered message was not admitted")
			}
			require.Equal(t, string(tail), sipRetainedSnapshot(s), "only unread lookahead remains after atomic handoff release")
			cancel()
			close(handler.release)
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("reader did not stop")
			}
			require.Empty(t, sipRetainedSnapshot(s))
		})
	}
}

func TestSIPRetainedMalformedAndMissingCallIDRelease(t *testing.T) {
	for _, raw := range []string{
		"OPTIONS sip:x@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n",
		"OPTIONS sip:x@example.test SIP/2.0\r\nCall-ID: malformed\r\nContent-Length: -1\r\n\r\n",
		"OPTIONS sip:x@example.test SIP/2.0\r\nCall-ID: incomplete",
	} {
		t.Run(raw, func(t *testing.T) {
			handler := &recordingSIPHandler{}
			s, cancel := newResyncTestStream(t, handler)
			defer cancel()
			s.dataChan = make(chan streamChunk, 1)
			queueOwnedSIP(t, s, []byte(raw), 100, streamGap{}, 0)
			close(s.dataChan)
			s.processSIPFromReader(&streamChunkReader{stream: s, state: TCPStateOpening})
			require.Empty(t, sipRetainedSnapshot(s))
			require.Zero(t, handler.count())
		})
	}
}

func TestSIPNativeApplicationRetainedConflict(t *testing.T) {
	for _, stage := range []string{"partial-body", "lookahead", "queued", "reverse-wrap"} {
		t.Run(stage, func(t *testing.T) {
			handler := &integrityBlockedHandler{entered: make(chan string, 8), release: make(chan struct{})}
			cfg := DefaultConfig()
			factory := NewSipStreamFactoryWithConfig(t.Context(), handler, *cfg, nil).(*sipStreamFactory)
			recording := &integritySIPFactory{factory: factory}
			asm := reassembly.NewAssembler(reassembly.NewStreamPool(recording))
			asm.RejectConflictingOverlaps = true
			var release sync.Once
			t.Cleanup(func() {
				release.Do(func() { close(handler.release) })
				asm.FlushAll()
				require.NoError(t, factory.Shutdown())
			})
			flow := testNetFlow(t, "10.0.0.1", "10.0.0.2")
			reverse := stage == "reverse-wrap"
			base := uint32(100)
			if reverse {
				base = 0xfffffff0
			}
			feed := func(seq uint32, syn bool, payload []byte) {
				src, dst := layers.TCPPort(60421), layers.TCPPort(5060)
				net := flow
				if reverse {
					src, dst = dst, src
					net = flow.Reverse()
				}
				tcp := &layers.TCP{SrcPort: src, DstPort: dst, Seq: seq, SYN: syn, ACK: reverse && syn, BaseLayer: layers.BaseLayer{Payload: payload}}
				tcp.SetInternalPortsForTesting()
				asm.Assemble(net, tcp)
			}
			if reverse {
				opening := &layers.TCP{SrcPort: 60421, DstPort: 5060, Seq: 100, SYN: true}
				opening.SetInternalPortsForTesting()
				asm.Assemble(flow, opening)
			}
			feed(base, true, nil)
			root := recording.streams[0]
			half := root
			if reverse {
				half = root.reverse
			}
			var target []byte
			targetSeq := base + 1
			if stage == "partial-body" || stage == "reverse-wrap" {
				target = []byte("INVITE sip:x@example.test SIP/2.0\r\nCall-ID: partial\r\nContent-Length: 8\r\n\r\nabc")
				feed(targetSeq, false, target)
				waitFor(t, func() bool { return len(half.dataChan) == 0 }, "worker acquires incomplete body")
			} else {
				first := sipDirectionMessage("OPTIONS sip:x@example.test SIP/2.0", "already-admitted")
				target = sipDirectionMessage("INVITE sip:x@example.test SIP/2.0", "unadmitted")
				targetSeq += uint32(len(first))
				if stage == "lookahead" {
					feed(base+1, false, append(append([]byte(nil), first...), target...))
				} else {
					feed(base+1, false, first)
				}
				select {
				case <-handler.entered:
				case <-time.After(time.Second):
					t.Fatal("first handler did not enter")
				}
				if stage == "queued" {
					feed(targetSeq, false, target)
				}
				// Released first-message bytes are not retransmission history, even
				// while that already-admitted external handler remains blocked.
				changedFirst := append([]byte(nil), first...)
				changedFirst[0] = 'X'
				feed(base+1, false, changedFirst)
				require.False(t, root.integrityFenced())
			}
			require.NotEmpty(t, sipRetainedSnapshot(half))
			feed(targetSeq, false, target) // identical application-retained retransmission
			require.False(t, root.integrityFenced())
			conflict := append([]byte(nil), target...)
			conflict[len(conflict)-1] ^= 1
			before := GetTCPStreamMetrics().ConflictingOverlapAborts
			if reverse {
				// The incoming one-byte overlap begins after the sequence wrap while the
				// retained extent begins before it.
				feed(targetSeq+uint32(len(conflict)-1), false, conflict[len(conflict)-1:])
			} else {
				feed(targetSeq, false, conflict)
			}
			require.True(t, root.integrityFenced())
			require.EqualValues(t, 1, GetTCPStreamMetrics().ConflictingOverlapAborts-before)
			require.Empty(t, sipRetainedSnapshot(root))
			require.Empty(t, sipRetainedSnapshot(root.reverse))
			root.ReassemblyDiscontinuity(reassembly.Discontinuity{Reason: reassembly.ConflictingOverlap})
			require.EqualValues(t, 1, GetTCPStreamMetrics().ConflictingOverlapAborts-before)
			release.Do(func() { close(handler.release) })
			asm.FlushAll()
			waitFor(t, func() bool { return factory.GetActiveGoroutines() == 0 }, "fenced workers exit")
			if stage == "lookahead" || stage == "queued" {
				require.Equal(t, []string{"already-admitted"}, handler.snapshot())
			} else {
				require.Empty(t, handler.snapshot())
			}
		})
	}
}

func TestSIPNativeRetainedRearmPrefix(t *testing.T) {
	for _, conflict := range []bool{false, true} {
		t.Run(map[bool]string{false: "complete", true: "conflict"}[conflict], func(t *testing.T) {
			handler := &directionMessageHandler{}
			cfg := DefaultConfig()
			factory := NewSipStreamFactoryWithConfig(t.Context(), handler, *cfg, nil).(*sipStreamFactory)
			recording := &integritySIPFactory{factory: factory}
			asm := reassembly.NewAssembler(reassembly.NewStreamPool(recording))
			asm.RejectConflictingOverlaps = true
			t.Cleanup(func() { asm.FlushAll(); require.NoError(t, factory.Shutdown()) })
			flow := testNetFlow(t, "10.0.0.1", "10.0.0.2")
			feed := func(seq uint32, syn bool, data []byte) {
				tcp := &layers.TCP{SrcPort: 60421, DstPort: 5060, Seq: seq, SYN: syn, BaseLayer: layers.BaseLayer{Payload: data}}
				tcp.SetInternalPortsForTesting()
				asm.Assemble(flow, tcp)
			}
			feed(100, true, nil)
			root := recording.streams[0]
			root.cancel()
			waitFor(t, func() bool { return atomic.LoadInt32(&root.finished) != 0 }, "first half stops before rearm probe")
			message := sipDirectionMessage("OPTIONS sip:split@example.test SIP/2.0", "rearmed")
			prefix := message[:20]
			feed(101, false, prefix)
			require.Equal(t, string(prefix), sipRetainedSnapshot(root))
			feed(101, false, prefix)
			require.False(t, root.integrityFenced())
			if conflict {
				changed := append([]byte(nil), prefix...)
				changed[1] ^= 1
				feed(101, false, changed)
				require.True(t, root.integrityFenced())
				require.Empty(t, sipRetainedSnapshot(root))
				require.False(t, root.rearm())
			} else {
				feed(101+uint32(len(prefix)), false, message[len(prefix):])
				waitFor(t, func() bool { _, ok := handler.find("rearmed"); return ok }, "split rearm completes")
				require.Empty(t, sipRetainedSnapshot(root))
			}
		})
	}
}

func TestSIPRetainedMiddleReleaseAndAtomicFence(t *testing.T) {
	s := &bufferedSIPStream{ctx: context.Background()}
	s.retained = []sipRetainedRange{{begin: 0, end: 6, sequence: 100, data: []byte("abcdef")}, {begin: 6, end: 9, sequence: 106, data: []byte("ghi")}}
	s.releaseRange(2, 4)
	require.Equal(t, "abefghi", sipRetainedSnapshot(s))
	require.Equal(t, 1, s.CompareRetainedOverlap(reassembly.TCPDirClientToServer, 104, []byte("X")))
	require.True(t, s.integrityFenced())
	require.False(t, s.beginMessageHandoff())
}

func TestSIPRetainedCancellationWaitsForAdmittedHandlerAndRearmsCleanly(t *testing.T) {
	handler := &integrityBlockedHandler{entered: make(chan string, 8), release: make(chan struct{})}
	cfg := DefaultConfig()
	factory := NewSipStreamFactoryWithConfig(t.Context(), handler, *cfg, nil).(*sipStreamFactory)
	recording := &integritySIPFactory{factory: factory}
	asm := reassembly.NewAssembler(reassembly.NewStreamPool(recording))
	asm.RejectConflictingOverlaps = true
	var release sync.Once
	t.Cleanup(func() {
		release.Do(func() { close(handler.release) })
		asm.FlushAll()
		require.NoError(t, factory.Shutdown())
	})
	flow := testNetFlow(t, "10.0.0.1", "10.0.0.2")
	feed := func(seq uint32, syn bool, data []byte) {
		tcp := &layers.TCP{SrcPort: 60421, DstPort: 5060, Seq: seq, SYN: syn, BaseLayer: layers.BaseLayer{Payload: data}}
		tcp.SetInternalPortsForTesting()
		asm.Assemble(flow, tcp)
	}
	feed(100, true, nil)
	first := sipDirectionMessage("OPTIONS sip:x@example.test SIP/2.0", "admitted")
	feed(101, false, first)
	select {
	case <-handler.entered:
	case <-time.After(time.Second):
		t.Fatal("handler did not enter")
	}
	root := recording.streams[0]
	require.Empty(t, sipRetainedSnapshot(root), "admission releases its message before external callback")
	queued := sipDirectionMessage("OPTIONS sip:x@example.test SIP/2.0", "cancelled-queued")
	feed(101+uint32(len(first)), false, queued)
	root.cancel()
	require.Equal(t, string(queued), sipRetainedSnapshot(root), "blocked worker still actually owns queued data")
	require.Zero(t, atomic.LoadInt32(&root.finished))
	release.Do(func() { close(handler.release) })
	waitFor(t, func() bool { return atomic.LoadInt32(&root.finished) != 0 }, "cancelled worker returns and releases queued ownership")
	require.Empty(t, sipRetainedSnapshot(root))
	fresh := sipDirectionMessage("OPTIONS sip:x@example.test SIP/2.0", "fresh-rearm")
	seq := 101 + uint32(len(first)+len(queued))
	feed(seq, false, fresh[:19])
	require.Equal(t, string(fresh[:19]), sipRetainedSnapshot(root))
	feed(seq+19, false, fresh[19:])
	select {
	case id := <-handler.entered:
		require.Equal(t, "fresh-rearm", id)
	case <-time.After(time.Second):
		t.Fatal("new worker did not rearm")
	}
	require.Equal(t, []string{"admitted", "fresh-rearm"}, handler.snapshot())
	require.Empty(t, sipRetainedSnapshot(root))
}

func TestSIPRetainedUnknownExternalSGDoesNotInventSequences(t *testing.T) {
	s := &bufferedSIPStream{}
	payload := []byte("original")
	begin := s.retainChunk(&fakeScatterGather{data: payload}, payload)
	require.Zero(t, begin)
	require.Empty(t, sipRetainedSnapshot(s))
	require.Zero(t, s.CompareRetainedOverlap(reassembly.TCPDirClientToServer, 0, []byte("changed!")))
	require.False(t, s.integrityFenced())
}

func TestSIPRetainedReaderExitRacingPublicationReleasesOldQueue(t *testing.T) {
	for range 50 {
		cfg := DefaultConfig()
		factory := NewSipStreamFactoryWithConfig(t.Context(), &directionMessageHandler{}, *cfg, nil).(*sipStreamFactory)
		recording := &integritySIPFactory{factory: factory}
		asm := reassembly.NewAssembler(reassembly.NewStreamPool(recording))
		asm.RejectConflictingOverlaps = true
		flow := testNetFlow(t, "10.0.0.1", "10.0.0.2")
		opening := &layers.TCP{SrcPort: 60421, DstPort: 5060, Seq: 100, SYN: true}
		opening.SetInternalPortsForTesting()
		asm.Assemble(flow, opening)
		root := recording.streams[0]
		started := make(chan struct{})
		stopped := make(chan struct{})
		go func() { <-started; root.cancel(); close(stopped) }()
		payload := &layers.TCP{SrcPort: 60421, DstPort: 5060, Seq: 101, BaseLayer: layers.BaseLayer{Payload: []byte("not a SIP start\r\n")}}
		payload.SetInternalPortsForTesting()
		close(started)
		asm.Assemble(flow, payload)
		<-stopped
		waitFor(t, func() bool { return atomic.LoadInt32(&root.finished) != 0 }, "cancelled worker publishes terminal gate")
		// finished permits new publication cleanup; its workerMu also protects
		// completion of the old queue drain and any subsequent rearm.
		root.workerMu.Lock()
		require.Empty(t, root.dataChan)
		require.Empty(t, sipRetainedSnapshot(root))
		root.workerMu.Unlock()
		asm.FlushAll()
		require.NoError(t, factory.Shutdown())
	}
}
