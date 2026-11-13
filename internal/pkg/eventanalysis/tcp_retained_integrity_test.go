package eventanalysis

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/stretchr/testify/require"
)

func onlyApplicationStream(t *testing.T, r *Runtime) *applicationStream {
	t.Helper()
	require.Len(t, r.activeTCPFlows, 1)
	for _, stream := range r.activeTCPFlows {
		return stream
	}
	panic("unreachable")
}

func TestTCPRetainedApplicationConflictRejectsNewSuffix(t *testing.T) {
	for _, opening := range []uint32{100, ^uint32(0) - 8} {
		r, dispatcher, sink := testRuntime(t, 64)
		source := Source{NodeID: "node"}
		at := time.Unix(900, 0)
		prefix := "GET /pending HTTP/1.1\r\nHost: "
		// SYN payload has been copied into application framing, with no native
		// KeepFrom or out-of-order page left to detect this retransmission.
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 80, opening, true, []byte(prefix), at)))
		stream := onlyApplicationStream(t, r)
		require.Equal(t, prefix, string(stream.buffer))
		require.Len(t, stream.bufferRanges, 1)
		require.Equal(t, reassembly.Sequence(opening).Add(1), stream.bufferRanges[0].sequence)
		// Identical delivered retransmissions stay benign and nonduplicating.
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 80, opening, true, []byte(prefix), at)))
		require.Equal(t, prefix, string(stream.buffer))
		bad := "X" + prefix[1:] + "example.test\r\n\r\n"
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 80, opening+1, false, []byte(bad), at)))
		require.True(t, stream.integrityFailed)
		require.Nil(t, stream.buffer)
		require.Nil(t, stream.bufferRanges)
		require.EqualValues(t, 1, r.Stats().ReassemblyAborts)
		require.EqualValues(t, 1, r.tcpAssembler.LimitStats().ConflictingOverlapEvents)
		require.EqualValues(t, 1, r.tcpAssembler.LimitStats().ConflictingOverlapBytes)
		r.EOF()
		require.NoError(t, dispatcher.Flush(context.Background()))
		sink.mu.Lock()
		for _, event := range sink.events {
			require.NotEqual(t, events.KindHTTP, event.Kind(), "reject the conflicting prefix and its previously unseen suffix")
		}
		sink.mu.Unlock()
	}
}

func TestTCPApplicationFramingSeparatesDirections(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	at := time.Unix(1000, 0)
	observe := func(reverse bool, seq uint32, flags, payload string) {
		require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, seq, 0, flags, payload, at)))
	}
	observe(false, 100, "S", "")
	observe(true, 100, "SA", "")
	prefix := "GET /client HTTP/1.1\r\nHost: "
	observe(false, 101, "A", prefix)
	observe(true, 101, "A", "HTTP/1.1 204 No Content\r\n\r\n")
	stream := onlyApplicationStream(t, r)
	require.Equal(t, prefix, string(stream.buffer), "reverse response must not finish the forward request")
	require.NotNil(t, stream.reverse)
	require.Empty(t, stream.reverse.buffer)
	require.Equal(t, "192.0.2.80", stream.reverse.netFlow.Src().String())
	observe(false, 101+uint32(len(prefix)), "A", "example.test\r\n\r\n")
	reverse := stream.reverse
	r.EOF()
	require.NoError(t, dispatcher.Flush(context.Background()))
	require.Zero(t, r.Stats().ReassemblyAborts)
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var http []events.HTTPEvent
	for _, event := range sink.events {
		if e, ok := event.(events.HTTPEvent); ok {
			http = append(http, e)
		}
	}
	require.Len(t, http, 2)
	require.EqualValues(t, 204, http[0].StatusCode)
	// HTTP event mapping keeps client-oriented endpoints for both request and
	// response; its input must still describe the actual directional payload.
	require.Equal(t, "192.0.2.20", http[0].Envelope().Flow.SourceAddress.String())
	require.EqualValues(t, 42000, http[0].Envelope().Flow.SourcePort)
	require.Equal(t, "192.0.2.80", http[0].Envelope().Flow.DestinationAddress.String())
	require.EqualValues(t, 80, http[0].Envelope().Flow.DestinationPort)
	require.Equal(t, "192.0.2.20", http[1].Envelope().Flow.SourceAddress.String())
	require.EqualValues(t, 42000, http[1].Envelope().Flow.SourcePort)
	require.Equal(t, "/client", http[1].URI)
	require.Equal(t, "example.test", http[1].Host)
	require.Nil(t, stream.bufferStorage)
	require.Nil(t, reverse.bufferStorage)
	require.Nil(t, stream.bufferRanges)
	require.Nil(t, reverse.bufferRanges)
	require.Nil(t, stream.reverse)
	require.Zero(t, r.ReassemblyRetentionStats().Used)
}

func TestTCPApplicationConflictUsesDirectionAndClearsBothHalves(t *testing.T) {
	r, _, _ := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	at := time.Unix(1100, 0)
	observe := func(reverse bool, seq uint32, flags, payload string) {
		require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, seq, 0, flags, payload, at)))
	}
	observe(false, 100, "S", "")
	observe(true, 100, "SA", "")
	client := "GET /client HTTP/1.1\r\nHost: "
	server := "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"
	observe(false, 101, "A", client)
	observe(true, 101, "A", server)
	observe(false, 101, "A", client)
	stream := onlyApplicationStream(t, r)
	require.False(t, stream.integrityFailed, "equal sequence positions in opposite directions are independent")
	require.Equal(t, server, string(stream.reverse.buffer))
	observe(true, 101, "A", "X"+server[1:])
	require.True(t, stream.integrityFailed)
	require.True(t, stream.reverse.integrityFailed)
	require.Nil(t, stream.buffer)
	require.Nil(t, stream.reverse.buffer)
	require.Nil(t, stream.bufferRanges)
	require.Nil(t, stream.reverse.bufferRanges)
	require.EqualValues(t, 1, r.Stats().ReassemblyAborts)
}

func TestTCPApplicationComparisonReleasesConsumedPrefix(t *testing.T) {
	r, _, _ := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	at := time.Unix(1200, 0)
	complete := "GET /first HTTP/1.1\r\nHost: first.test\r\n\r\n"
	pending := "GET /second HTTP/1.1\r\nHost: "
	observe := func(reverse bool, seq uint32, flags, payload string) {
		require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, seq, 0, flags, payload, at)))
	}
	observe(false, 100, "S", complete+pending)
	observe(true, 500, "SA", "HTTP/1.1 204 No Content\r\n\r\n")
	stream := onlyApplicationStream(t, r)
	require.Equal(t, pending, string(stream.buffer))
	require.Len(t, stream.bufferRanges, 1)
	require.EqualValues(t, 101+len(complete), stream.bufferRanges[0].sequence)
	// Request and dependent response are complete: the original header is no
	// longer authority, and an unrelated pending message keeps only its prefix.
	observe(false, 101, "A", "X"+complete[1:])
	require.False(t, stream.integrityFailed)
	secondSeq := uint32(101 + len(complete))
	observe(false, secondSeq, "A", "X"+pending[1:])
	require.True(t, stream.integrityFailed)
}

func TestTCPApplicationSequenceRangesCoalesceSegmentedInput(t *testing.T) {
	r, _, _ := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	at := time.Unix(1300, 0)
	prefix := "GET /" + strings.Repeat("x", 256)
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 80, 100, true, nil, at)))
	for i := range prefix {
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 80, uint32(101+i), false, []byte{prefix[i]}, at)))
	}
	stream := onlyApplicationStream(t, r)
	require.Equal(t, prefix, string(stream.buffer))
	require.Len(t, stream.bufferRanges, 1, "contiguous segmentation must not retain one metadata entry per packet")
	r.EOF()
	require.Nil(t, stream.bufferRanges)
	require.Nil(t, stream.bufferStorage)
}

func TestTCPTLSRetainedPayloadRangesAcrossRecords(t *testing.T) {
	for _, split := range []int{1, 20} {
		r, dispatcher, sink := testRuntime(t, 64)
		source := Source{NodeID: "node"}
		at := time.Unix(1400, 0)
		handshake := testClientHello()[5:]
		first := append([]byte{22, 3, 1, 0, byte(split)}, handshake[:split]...)
		second := append([]byte{22, 3, 1, 0, 20}, handshake[split:split+20]...)
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1000, true, nil, at)))
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1001, false, first, at)))
		secondSeq := uint32(1001 + len(first))
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, secondSeq, false, second, at)))
		stream := onlyApplicationStream(t, r)
		require.Empty(t, stream.buffer)
		require.Empty(t, stream.bufferRanges)
		require.Equal(t, handshake[:split+20], stream.tlsFramer.Handshake)
		require.Len(t, stream.tlsFramer.Ranges, 2, "record headers create real sequence gaps in the copied handshake")
		require.EqualValues(t, 1006, stream.tlsFramer.Ranges[0].Sequence)
		require.EqualValues(t, secondSeq+5, stream.tlsFramer.Ranges[1].Sequence)
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, secondSeq, false, second, at)))
		require.False(t, stream.integrityFailed)
		bad := append([]byte(nil), second[5:]...)
		bad[0] ^= 1
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, secondSeq+5, false, bad, at)))
		require.True(t, stream.integrityFailed)
		require.Nil(t, stream.tlsFramer.Handshake)
		require.Nil(t, stream.tlsFramer.Ranges)
		require.EqualValues(t, 1, r.tcpAssembler.LimitStats().ConflictingOverlapBytes)
		r.EOF()
		require.NoError(t, dispatcher.Flush(context.Background()))
		sink.mu.Lock()
		for _, event := range sink.events {
			require.NotEqual(t, events.KindTLS, event.Kind())
		}
		sink.mu.Unlock()
	}
}

func TestTCPTLSComparisonReleasesCompletedHandshake(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	at := time.Unix(1500, 0)
	record := testClientHello()
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1000, true, nil, at)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1001, false, record, at)))
	stream := onlyApplicationStream(t, r)
	require.Empty(t, stream.tlsFramer.Handshake)
	require.Nil(t, stream.tlsFramer.Ranges)
	bad := append([]byte(nil), record[5:]...)
	bad[0] ^= 1
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1006, false, bad, at)))
	require.False(t, stream.integrityFailed, "emitted handshake bytes are no longer live comparison ownership")
	r.EOF()
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	count := 0
	for _, event := range sink.events {
		if event.Kind() == events.KindTLS {
			count++
		}
	}
	require.Equal(t, 1, count)
}

func TestTCPApplicationDirectionsShareExistingFramingLimit(t *testing.T) {
	r, _, _ := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	at := time.Unix(1600, 0)
	sequence := [2]uint32{101, 501}
	observe := func(index int, flags, payload string) {
		seq := sequence[index]
		require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", index == 1, seq, 0, flags, payload, at)))
		sequence[index] += uint32(len(payload))
	}
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 100, 0, "S", "", at)))
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", true, 500, 0, "SA", "", at)))
	observe(0, "A", "POST /upload HTTP/1.1\r\nContent-Length: 1048000\r\n\r\n")
	observe(1, "A", "HTTP/1.1 200 OK\r\nContent-Length: 1048000\r\n\r\n")
	stream := onlyApplicationStream(t, r)
	remaining := maxReassembledApplicationBytes - len(stream.buffer) - len(stream.reverse.buffer) - stream.httpControl.RetainedBytes()
	for index := 0; remaining > 0; index = 1 - index {
		n := min(remaining, 32*1024)
		observe(index, "A", strings.Repeat("x", n))
		remaining -= n
	}
	require.False(t, stream.integrityFailed)
	require.Equal(t, maxReassembledApplicationBytes, len(stream.buffer)+len(stream.reverse.buffer)+stream.httpControl.RetainedBytes())
	observe(1, "A", "x")
	require.True(t, stream.integrityFailed, "direction separation must not multiply the existing connection framing bound")
	require.Nil(t, stream.bufferStorage)
	require.Nil(t, stream.reverse.bufferStorage)
	require.EqualValues(t, 1, r.Stats().ReassemblyAborts)
}

func TestApplicationOverlapHalfSequenceSpaceIsDisjoint(t *testing.T) {
	ranges := []applicationSequenceRange{{begin: 0, end: 4, sequence: reassembly.Sequence(0x80000000)}}
	require.Zero(t, compareApplicationRanges([]byte("held"), ranges, 0, []byte("next")))
}

func TestHTTPFramingFailureStopsOnlyItsDirection(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	at := time.Unix(1700, 0)
	observe := func(reverse bool, seq uint32, flags, payload string) {
		require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, seq, 0, flags, payload, at)))
	}
	observe(false, 100, "S", "")
	observe(true, 500, "SA", "")
	bad := "POST /bad HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"
	observe(false, 101, "A", bad)
	observe(false, 101+uint32(len(bad)), "A", "GET /smuggled HTTP/1.1\r\n\r\n")
	observe(true, 501, "A", "HTTP/1.1 304 Not Modified\r\nContent-Length: 999\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n")
	stream := onlyApplicationStream(t, r)
	require.True(t, stream.httpFramingLost)
	require.False(t, stream.reverse.httpFramingLost)
	r.EOF()
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var http []events.HTTPEvent
	for _, e := range sink.events {
		if e, ok := e.(events.HTTPEvent); ok {
			http = append(http, e)
		}
	}
	require.Len(t, http, 2)
	require.EqualValues(t, 304, http[0].StatusCode)
	require.Zero(t, http[0].ResponseBodyLength)
	require.EqualValues(t, 204, http[1].StatusCode)
}
