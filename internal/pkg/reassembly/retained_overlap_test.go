package reassembly

import (
	"bytes"
	"strconv"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type retainedOverlapFactory struct{ stream *retainedOverlapStream }

func (f *retainedOverlapFactory) New(gopacket.Flow, gopacket.Flow, *layers.TCP, AssemblerContext) Stream {
	return f.stream
}

type retainedOverlapStream struct {
	integrityStream
	compare   func(TCPFlowDirection, Sequence, []byte) int
	assembled func(ScatterGather)
	checks    int
}

func (s *retainedOverlapStream) CompareRetainedOverlap(direction TCPFlowDirection, sequence Sequence, incoming []byte) int {
	s.checks++
	if s.compare != nil {
		return s.compare(direction, sequence, incoming)
	}
	return 0
}
func (s *retainedOverlapStream) ReassembledSG(sg ScatterGather, ac AssemblerContext) {
	if s.assembled != nil {
		s.assembled(sg)
	}
	s.integrityStream.ReassembledSG(sg, ac)
}

func TestRetainedOverlapCheckerPrecedesAcceptAndRejectsWholeIncoming(t *testing.T) {
	at := time.Unix(100, 0)
	s := &retainedOverlapStream{}
	a := NewAssembler(NewStreamPool(&retainedOverlapFactory{stream: s}))
	a.RejectConflictingOverlaps = true
	t.Cleanup(func() { a.FlushAll() })
	feedIntegrityTCP(a, 12000, false, 100, "S", nil, at)
	feedIntegrityTCP(a, 12000, false, 101, "A", []byte("original"), at)
	accepted := s.accepted
	conn := integrityConnection(t, a, 12000)
	require.Zero(t, conn.c2s.pages, "application copy has no native retained page")
	s.compare = func(direction TCPFlowDirection, sequence Sequence, incoming []byte) int {
		require.Equal(t, TCPDirClientToServer, direction)
		require.Equal(t, Sequence(101), sequence)
		require.Equal(t, "OriginalNEW", string(incoming))
		require.Equal(t, accepted, s.accepted)
		require.Equal(t, at, conn.c2s.lastSeen)
		return 1
	}
	feedIntegrityTCP(a, 12000, false, 101, "A", []byte("OriginalNEW"), at.Add(time.Hour))
	require.Len(t, s.events, 1)
	require.Equal(t, 1, s.events[0].Bytes)
	require.Equal(t, accepted, s.accepted)
	require.Equal(t, "original", string(s.data[0]), "new suffix is rejected too")
	require.True(t, conn.failed)
	require.Equal(t, at, conn.c2s.lastSeen)
	checks := s.checks
	feedIntegrityTCP(a, 12000, false, 109, "A", []byte("after"), at.Add(2*time.Hour))
	require.Equal(t, checks, s.checks, "failed generation does not call application checker again")
	require.Equal(t, accepted, s.accepted)
	require.Equal(t, "original", string(s.data[0]))
}

func TestRetainedOverlapCheckerNormalizesSYNAndSkipsNativeConflicts(t *testing.T) {
	s := &retainedOverlapStream{}
	a := NewAssembler(NewStreamPool(&retainedOverlapFactory{stream: s}))
	a.RejectConflictingOverlaps = true
	t.Cleanup(func() { a.FlushAll() })
	s.compare = func(direction TCPFlowDirection, seq Sequence, payload []byte) int {
		require.Equal(t, TCPDirClientToServer, direction)
		require.Zero(t, int(seq), "SYN consumes max uint32 sequence")
		require.Equal(t, "same", string(payload))
		return 0
	}
	at := time.Unix(100, 0)
	feedIntegrityTCP(a, 12001, false, ^uint32(0), "S", []byte("same"), at)
	require.Equal(t, 1, s.checks)
	s.compare = nil
	feedIntegrityTCP(a, 12001, false, 10, "A", []byte("queued"), at)
	checks := s.checks
	s.compare = func(TCPFlowDirection, Sequence, []byte) int {
		t.Fatal("native conflict must not be counted again by application")
		return 99
	}
	feedIntegrityTCP(a, 12001, false, 10, "A", []byte("Queued"), at)
	require.Equal(t, checks, s.checks)
	require.Len(t, s.events, 1)
	require.Equal(t, 1, s.events[0].Bytes)
}

// Hiding the optional native range method simulates an external ScatterGather.
type externalSequenceSG struct{ ScatterGather }

func TestSequenceRangesCoverSavedQueuedPagesAndWrap(t *testing.T) {
	for _, initial := range []uint32{100, ^uint32(0) - 5} {
		t.Run(strconv.FormatUint(uint64(initial), 10), func(t *testing.T) {
			s := &retainedOverlapStream{}
			a := NewAssembler(NewStreamPool(&retainedOverlapFactory{stream: s}))
			t.Cleanup(func() { a.FlushAll() })
			start := initial + 1
			calls := 0
			s.assembled = func(sg ScatterGather) {
				available, saved := sg.Lengths()
				if available == 0 {
					require.True(t, ForEachSequenceRange(sg, func(int, int, Sequence) { t.Fatal("empty SG must not have byte ranges") }))
					return
				}
				calls++
				fetched := sg.Fetch(available)
				offset := 0
				base := start
				if calls > 1 {
					base += 13
					require.Equal(t, 2487, saved)
				}
				ranges := 0
				require.True(t, ForEachSequenceRange(sg, func(begin, end int, seq Sequence) {
					ranges++
					require.Equal(t, offset, begin)
					require.Greater(t, end, begin)
					require.Equal(t, Sequence(uint32(base+uint32(begin))), seq)
					require.Len(t, fetched[begin:end], end-begin)
					offset = end
				}))
				require.Equal(t, available, offset)
				if calls == 1 {
					sg.KeepFrom(13)
				} else {
					require.Greater(t, ranges, 3, "saved and queued multipage ranges remain exact")
					require.Equal(t, 4997, available)
				}
				externalCalls := 0
				require.False(t, ForEachSequenceRange(externalSequenceSG{sg}, func(int, int, Sequence) { externalCalls++ }))
				require.Zero(t, externalCalls, "missing sequence support never invents sequence zero")
			}
			at := time.Unix(100, 0)
			feedIntegrityTCP(a, 12002, false, initial, "S", nil, at)
			feedIntegrityTCP(a, 12002, false, start, "A", bytes.Repeat([]byte{'a'}, 2500), at)
			feedIntegrityTCP(a, 12002, false, start+2510, "A", bytes.Repeat([]byte{'b'}, 2500), at)
			feedIntegrityTCP(a, 12002, false, start+2500, "A", bytes.Repeat([]byte{'g'}, 10), at)
			require.Equal(t, 2, calls)
		})
	}
}

func TestRetainedOverlapCheckerIdenticalRetransmissionAndDirectionIsolation(t *testing.T) {
	s := &retainedOverlapStream{}
	a := NewAssembler(NewStreamPool(&retainedOverlapFactory{stream: s}))
	a.RejectConflictingOverlaps = true
	t.Cleanup(func() { a.FlushAll() })
	at := time.Unix(100, 0)
	feedIntegrityTCP(a, 12003, false, 100, "S", nil, at)
	feedIntegrityTCP(a, 12003, false, 101, "A", []byte("original"), at)
	s.compare = func(direction TCPFlowDirection, sequence Sequence, payload []byte) int {
		if direction != TCPDirClientToServer {
			return 0
		}
		require.Equal(t, Sequence(101), sequence)
		require.Equal(t, "original", string(payload))
		return 0
	}
	checks := s.checks
	feedIntegrityTCP(a, 12003, false, 101, "A", []byte("original"), at)
	require.Equal(t, checks+1, s.checks, "old retransmission is checked even without a new SG callback")
	require.Equal(t, "original", string(s.data[0]), "identical bytes are not emitted twice")
	feedIntegrityTCP(a, 12003, true, 101, "A", []byte("DIFFERENT"), at)
	require.Equal(t, "DIFFERENT", string(s.data[1]), "opposite-direction sequence numbers are independent")
	require.Empty(t, s.events)
	require.False(t, integrityConnection(t, a, 12003).failed)
}

func TestRetainedOverlapHalfSequenceSpaceIsDisjoint(t *testing.T) {
	// MinInt32 must be rejected as disjoint before negation on 32-bit hosts.
	half := &halfconnection{first: &page{seq: Sequence(0x80000000), bytes: []byte("held")}}
	require.Zero(t, conflictingRetainedBytes(half, 0, []byte("next")))
}
