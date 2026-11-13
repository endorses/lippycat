//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"encoding/binary"
	"testing"

	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/stretchr/testify/require"
)

type streamTestBudget struct {
	used, peak, limit uint64
	rejected          string
}

func (b *streamTestBudget) ReserveTLS(n uint64, kind string) bool {
	if n > b.limit-b.used {
		b.rejected = kind
		return false
	}
	b.used += n
	b.peak = max(b.peak, b.used)
	return true
}
func (b *streamTestBudget) ReleaseTLS(n uint64) {
	if n > b.used {
		panic("release exceeds TLS test ownership")
	}
	b.used -= n
}
func (b *streamTestBudget) RejectTLS(kind string) bool { b.rejected = kind; return false }

type streamTestRanges []StreamRange

func (r streamTestRanges) RangeCount() int         { return len(r) }
func (r streamTestRanges) Range(i int) StreamRange { return r[i] }
func streamRecord(payload []byte) []byte {
	return append(binary.BigEndian.AppendUint16([]byte{22, 3, 3}, uint16(len(payload))), payload...)
}
func streamRanges(sequence int, length int) streamTestRanges {
	return streamTestRanges{{0, length, reassembly.Sequence(sequence)}}
}
func streamMessage(body ...byte) []byte { return append([]byte{1, 0, 0, byte(len(body))}, body...) }

func TestStreamFramerSharesRecordHeaderAcrossCompleteAndIncompleteOwners(t *testing.T) {
	b := &streamTestBudget{limit: 1 << 20}
	var f StreamFramer[int]
	first, second := streamMessage(1, 2), streamMessage(3, 4, 5)
	record := streamRecord(append(append([]byte(nil), first...), second[:4]...))
	var messages [][]byte
	var sequences [][]int
	h := StreamHooks[int]{MaxBytes: 1 << 20, Budget: b, Merge: func(a, z int) int { return a + z }, ContextBytes: func(int) (uint64, bool) { return 8, true }}
	h.Emit = func(m StreamMessage[int]) bool {
		messages = append(messages, append([]byte(nil), m.Handshake...))
		var seqs []int
		m.VisitRanges(func(r StreamRange) {
			for i := r.Begin; i < r.End; i++ {
				seqs = append(seqs, int(r.Sequence.Add(i-r.Begin)))
			}
		})
		sequences = append(sequences, seqs)
		require.Positive(t, b.used, "callback borrows charged backing")
		return true
	}
	require.Equal(t, StreamAccepted, f.Feed(record, streamRanges(100, len(record)), 1, h))
	require.Equal(t, [][]byte{first}, messages)
	require.Equal(t, []int{100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110}, sequences[0])
	require.Equal(t, record[:5], f.Headers)
	require.Equal(t, StreamPending, f.Finish())
	require.Equal(t, 1, f.CompareRetainedOverlap(102, []byte{255}), "shared header remains conflicting evidence")
	require.Zero(t, f.CompareRetainedOverlap(105, []byte{255}), "completed payload is not permanent retransmission history")
	next := streamRecord(second[4:])
	require.Equal(t, StreamAccepted, f.Feed(next, streamRanges(100+len(record), len(next)), 2, h))
	require.Equal(t, [][]byte{first, second}, messages)
	// Header 100 belongs to both messages; the successor also owns header115.
	require.Equal(t, []int{100, 101, 102, 103, 104, 115, 116, 117, 118, 119, 111, 112, 113, 114, 120, 121, 122}, sequences[1])
	require.Equal(t, StreamAccepted, f.Finish())
	require.Zero(t, b.used)
	require.Empty(t, f.Handshake)
	require.Empty(t, f.Headers)
	f.Close(b)
	require.Zero(t, b.used)
}

func TestStreamFramerRecordAndHandshakeBoundaries(t *testing.T) {
	first, second := streamMessage(1, 2, 3), streamMessage(4, 5)
	for split := 1; split < len(first); split++ {
		t.Run(string(rune('a'+split)), func(t *testing.T) {
			b := &streamTestBudget{limit: 1 << 20}
			var f StreamFramer[int]
			var got [][]byte
			h := StreamHooks[int]{MaxBytes: 1 << 20, Budget: b, Emit: func(m StreamMessage[int]) bool { got = append(got, append([]byte(nil), m.Handshake...)); return true }}
			a := streamRecord(first[:split])
			z := streamRecord(append(append([]byte(nil), first[split:]...), second...))
			for n := 0; n < len(a); n++ {
				_, status := NextRecord(a[:n], h.MaxBytes)
				require.Equal(t, StreamPending, status)
			}
			require.Equal(t, StreamAccepted, f.Feed(a, streamRanges(100, len(a)), 0, h))
			require.Empty(t, got)
			require.Equal(t, StreamAccepted, f.Feed(z, streamRanges(100+len(a), len(z)), 0, h))
			require.Equal(t, [][]byte{first, second}, got)
			require.Zero(t, b.used)
		})
	}
}

func TestStreamFramerReplacementAndCallbackRefusalKeepBackingCharged(t *testing.T) {
	b := &streamTestBudget{limit: 1 << 20}
	var f StreamFramer[int]
	pending := streamRecord([]byte{1, 0, 0, 100, 1, 2, 3, 4})
	h := StreamHooks[int]{MaxBytes: 1 << 20, Budget: b, ContextBytes: func(n int) (uint64, bool) { return uint64(n), true }, Emit: func(StreamMessage[int]) bool { return false }}
	require.Equal(t, StreamAccepted, f.Feed(pending, streamRanges(1, len(pending)), 8, h))
	original := &f.Handshake[0]
	before := b.used
	b.limit = before + 15
	require.False(t, f.PrepareRecord(len(pending), streamRanges(20, len(pending)), 8, h))
	require.Equal(t, before, b.used)
	require.Same(t, original, &f.Handshake[0])
	require.Equal(t, "buffer", b.rejected)
	b.limit = 1 << 20
	f.Close(b)
	require.Zero(t, b.used)
	complete := streamRecord(streamMessage(1))
	require.Equal(t, StreamRejected, f.Feed(complete, streamRanges(100, len(complete)), 8, h))
	require.Positive(t, b.used)
	require.Equal(t, 1, f.CompareRetainedOverlap(105, []byte{255}))
	f.Close(b)
	require.Zero(t, b.used)
}

func TestStreamFramerOpaqueInvalidAndIncompleteHaveNoInventedMessages(t *testing.T) {
	b := &streamTestBudget{limit: 1 << 20}
	var f StreamFramer[int]
	emitted := 0
	h := StreamHooks[int]{MaxBytes: 64, Budget: b, Emit: func(StreamMessage[int]) bool { emitted++; return true }}
	opaque := []byte{23, 3, 3, 0, 2, 1, 2}
	require.Equal(t, StreamOpaque, f.Feed(opaque, streamRanges(1, len(opaque)), 0, h))
	require.Zero(t, b.used)
	for _, record := range [][]byte{{19, 3, 3, 0, 0}, {22, 3, 255, 0, 0}, {22, 3, 3, 0x40, 1}} {
		_, status := NextRecord(record, h.MaxBytes)
		require.Equal(t, StreamInvalid, status)
	}
	huge := streamRecord([]byte{1, 0, 1, 0})
	require.Equal(t, StreamInvalid, f.Feed(huge, streamRanges(1, len(huge)), 0, h))
	require.Zero(t, emitted)
	require.Equal(t, StreamInvalid, f.Feed(streamRecord(streamMessage(9)), streamRanges(30, 10), 0, h), "terminal framing never resynchronizes into a later hello")
	require.Equal(t, StreamInvalid, f.Finish())
	require.Positive(t, b.used)
	f.Close(b)
	require.Zero(t, b.used)
	incomplete := streamRecord([]byte{1, 0, 0, 4, 1})
	require.Equal(t, StreamAccepted, f.Feed(incomplete, streamRanges(1, len(incomplete)), 0, h))
	require.Equal(t, StreamPending, f.Finish())
	require.Zero(t, emitted)
	f.Close(b)
	require.Zero(t, b.used)
}
