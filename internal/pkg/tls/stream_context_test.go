//go:build cli || hunter || processor || tap || tui || all

package tls

import (
	"encoding/binary"
	"fmt"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

type streamContextFixture struct {
	first, last string
	partial     bool
}

func streamContextHooks(b *streamTestBudget) StreamHooks[streamContextFixture] {
	return StreamHooks[streamContextFixture]{MaxBytes: 1 << 20, Budget: b, ContextBytes: func(c streamContextFixture) (uint64, bool) {
		return uint64(unsafe.Sizeof(c) + uintptr(len(c.first)+len(c.last))), true
	}, Merge: func(a, z streamContextFixture) streamContextFixture {
		a.last = z.last
		a.partial = a.partial || z.partial
		return a
	}}
}

func TestStreamFramerSuccessorOwnsRemainingRecordVersionAndContext(t *testing.T) {
	b := &streamTestBudget{limit: 1 << 20}
	var f StreamFramer[streamContextFixture]
	first, second := streamMessage(1, 2, 3, 4), streamMessage(5, 6, 7, 8, 9)
	r1 := streamRecord(first[:5])
	binary.BigEndian.PutUint16(r1[1:3], VersionTLS10)
	r2 := streamRecord(append(append([]byte(nil), first[5:]...), second[:5]...))
	r3 := streamRecord(second[5:])
	binary.BigEndian.PutUint16(r3[1:3], VersionTLS13)
	marks := []streamContextFixture{{"first", "first", true}, {"second", "second", false}, {"third", "third", false}}
	h := streamContextHooks(b)
	var versions []uint16
	var contexts []streamContextFixture
	h.Emit = func(m StreamMessage[streamContextFixture]) bool {
		versions = append(versions, m.RecordVersion)
		contexts = append(contexts, m.Context)
		return true
	}
	require.Equal(t, StreamAccepted, f.Feed(r1, streamRanges(100, len(r1)), marks[0], h))
	backing := f.contexts
	require.Equal(t, StreamAccepted, f.Feed(r2, streamRanges(100+len(r1), len(r2)), marks[1], h))
	require.Equal(t, []uint16{VersionTLS10}, versions)
	require.Equal(t, streamContextFixture{"first", "second", true}, contexts[0])
	require.EqualValues(t, VersionTLS12, f.RecordVersion)
	require.Equal(t, marks[1], f.Context, "completed predecessor cannot taint successor provenance")
	require.Zero(t, backing[0].value, "retired descriptor must stop retaining original source text")
	cost, _ := h.ContextBytes(marks[1])
	require.Equal(t, cost, f.Retention.ContextBytes)
	require.Positive(t, f.Retention.ContextMarksBytes, "shared descriptor backing remains owned")
	require.Equal(t, StreamAccepted, f.Feed(r3, streamRanges(100+len(r1)+len(r2), len(r3)), marks[2], h))
	require.Equal(t, []uint16{VersionTLS10, VersionTLS12}, versions)
	require.Equal(t, streamContextFixture{"second", "third", false}, contexts[1])
	require.Zero(t, b.used)
	require.Empty(t, f.Context)
	require.Empty(t, f.contexts)
}

func TestStreamFramerRecordContextRefusalPreservesPreviousOwner(t *testing.T) {
	b := &streamTestBudget{limit: 1 << 20}
	var f StreamFramer[streamContextFixture]
	h := streamContextHooks(b)
	r1 := streamRecord([]byte{1, 0, 0, 100})
	mark := streamContextFixture{"first", "first", true}
	require.Equal(t, StreamAccepted, f.Feed(r1, streamRanges(100, len(r1)), mark, h))
	r2 := streamRecord([]byte{0})
	require.True(t, f.PrepareRecord(len(r2), streamRanges(100+len(r1), len(r2)), mark, h))
	before := b.used
	prior := f.Context
	payload := &f.Handshake[0]
	contextBacking := &f.contexts[0]
	b.limit = b.used
	require.Equal(t, StreamRejected, f.Feed(r2, streamRanges(100+len(r1), len(r2)), streamContextFixture{"larger-source-context", "larger-source-context", false}, h))
	require.Equal(t, "metadata", b.rejected)
	require.Equal(t, before, b.used)
	require.Same(t, payload, &f.Handshake[0])
	require.Same(t, contextBacking, &f.contexts[0])
	require.Equal(t, prior, f.Context)
	require.Len(t, f.contexts, 1)
	f.Close(b)
	require.Zero(t, b.used)
}

func TestStreamFramerOpaqueRecordCannotBridgePendingHandshake(t *testing.T) {
	for _, kind := range []byte{RecordTypeApplicationData, RecordTypeAlert, RecordTypeHeartbeat, RecordTypeChangeCipherSpec} {
		t.Run(fmt.Sprintf("type=%d", kind), func(t *testing.T) {
			b := &streamTestBudget{limit: 1 << 20}
			var f StreamFramer[int]
			var emitted int
			h := StreamHooks[int]{MaxBytes: 1024, Budget: b, Emit: func(StreamMessage[int]) bool { emitted++; return true }}
			complete, pending := streamMessage(9), streamMessage(1, 2, 3, 4)
			first := streamRecord(append(append([]byte(nil), complete...), pending[:5]...))
			require.Equal(t, StreamAccepted, f.Feed(first, nil, 0, h))
			require.Equal(t, 1, emitted)
			opaque := []byte{kind, 3, 3, 0, 1, 1}
			result := f.Feed(opaque, nil, 0, h)
			tail := streamRecord(pending[5:])
			if kind == RecordTypeChangeCipherSpec {
				require.Equal(t, StreamOpaque, result)
				require.Equal(t, StreamAccepted, f.Feed(tail, nil, 0, h))
				require.Equal(t, 2, emitted, "compatibility CCS behavior stays separate")
			} else {
				require.Equal(t, StreamInvalid, result)
				require.Equal(t, StreamInvalid, f.Feed(tail, nil, 0, h))
				require.Equal(t, 1, emitted, "prior completed output survives without inventing a later hello")
			}
			f.Close(b)
			require.Zero(t, b.used)
		})
	}
}
