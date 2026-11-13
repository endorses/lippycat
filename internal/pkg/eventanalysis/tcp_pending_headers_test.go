package eventanalysis

import (
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

func TestTCPHTTPPendingHeadersRemainComparableUntilEOF(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	at := time.Unix(2000, 0)
	header := "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n"
	observe := func(sequence uint32, syn bool, text string) {
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 80, 40000, sequence, syn, []byte(text), at)))
	}
	observe(1000, true, "")
	observe(1001, false, header+"body")
	stream := onlyApplicationStream(t, r)
	require.Equal(t, header+"body", string(stream.buffer))
	require.Equal(t, len(header), stream.httpCloseHeaderBytes)
	// Force storage growth while the original header still authorizes a
	// pending response. Its sequence extents cannot refer to old addresses.
	observe(uint32(1001+len(header)+4), false, strings.Repeat("x", 4096))
	observe(1001, false, header)
	require.False(t, stream.integrityFailed)
	difference := strings.Index(header, "text/plain")
	observe(uint32(1001+difference), false, "X")
	require.True(t, stream.integrityFailed)
	require.Nil(t, stream.httpCloseBody)
	require.Zero(t, stream.httpCloseHeaderBytes)
	require.Nil(t, stream.bufferRanges)
	r.EOF()
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, event := range sink.events {
		require.NotEqual(t, events.KindHTTP, event.Kind(), "ambiguous pending headers must not produce a response")
	}
	require.EqualValues(t, 1, r.Stats().ReassemblyAborts)
}

func TestTCPHTTPPendingHeadersAndBodyShareFramingCapacity(t *testing.T) {
	r, _, _ := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	at := time.Unix(2100, 0)
	header := "HTTP/1.0 200 OK\r\n\r\n"
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 80, 40000, 1000, true, nil, at)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 80, 40000, 1001, false, []byte(header), at)))
	sequence := uint32(1001 + len(header))
	stream := onlyApplicationStream(t, r)
	for remaining := maxReassembledApplicationBytes - len(header) - stream.httpControl.RetainedBytes(); remaining > 0; {
		n := min(remaining, 32*1024)
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 80, 40000, sequence, false, []byte(strings.Repeat("x", n)), at)))
		remaining -= n
		sequence += uint32(n)
	}
	require.False(t, stream.integrityFailed)
	require.Equal(t, maxReassembledApplicationBytes, len(stream.buffer)+stream.httpControl.RetainedBytes())
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 80, 40000, sequence, false, []byte("x"), at)))
	require.True(t, stream.integrityFailed)
	require.Nil(t, stream.bufferStorage)
	require.Zero(t, stream.httpCloseHeaderBytes)
}

func TestTCPHTTPIdenticalHeaderOverlapDeliversNewBodySuffixOnce(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	at := time.Unix(2200, 0)
	header := "HTTP/1.0 200 OK\r\n\r\n"
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 80, 40000, 1000, true, nil, at)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 80, 40000, 1001, false, []byte(header+"part"), at)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 80, 40000, 1001, false, []byte(header+"partend"), at)))
	stream := onlyApplicationStream(t, r)
	require.Equal(t, header+"partend", string(stream.buffer))
	r.EOF()
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	count := 0
	for _, event := range sink.events {
		if e, ok := event.(events.HTTPEvent); ok {
			count++
			require.EqualValues(t, 7, e.ResponseBodyLength)
		}
	}
	require.Equal(t, 1, count)
	require.Zero(t, r.Stats().ReassemblyAborts)
	require.Nil(t, stream.bufferStorage)
	require.Nil(t, stream.bufferRanges)
}

func pendingTLSRecord(payload []byte) []byte {
	header := binary.BigEndian.AppendUint16([]byte{22, 3, 1}, uint16(len(payload)))
	return append(header, payload...)
}

func TestTCPTLSRecordHeadersRemainComparableWithCopiedPayload(t *testing.T) {
	r, _, _ := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	at := time.Unix(2300, 0)
	handshake := testClientHello()[5:]
	first, second := pendingTLSRecord(handshake[:20]), pendingTLSRecord(handshake[20:40])
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1000, true, nil, at)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1001, false, first, at)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, uint32(1001+len(first)), false, second, at)))
	stream := onlyApplicationStream(t, r)
	require.Empty(t, stream.buffer)
	require.Equal(t, append(append([]byte(nil), first[:5]...), second[:5]...), stream.tlsFramer.Headers)
	require.Equal(t, []int{20, 40}, stream.tlsFramer.HeaderPayloadEnds)
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1001, false, first[:5], at)))
	require.False(t, stream.integrityFailed)
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1002, false, []byte{2}, at)))
	require.True(t, stream.integrityFailed)
	require.Nil(t, stream.tlsFramer.Headers)
	require.Nil(t, stream.tlsFramer.HeaderRanges)
	require.Nil(t, stream.tlsFramer.HeaderPayloadEnds)
	require.EqualValues(t, 1, r.tcpAssembler.LimitStats().ConflictingOverlapBytes)
}

func TestTCPTLSSharedRecordHeaderSurvivesPartialSuccessor(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	at := time.Unix(2400, 0)
	hello := testClientHello()[5:]
	record := pendingTLSRecord(append(append([]byte(nil), hello...), hello[:8]...))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1000, true, nil, at)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1001, false, record, at)))
	stream := onlyApplicationStream(t, r)
	require.Len(t, stream.tlsFramer.Handshake, 8)
	require.Equal(t, []int{8}, stream.tlsFramer.HeaderPayloadEnds)
	require.Equal(t, record[:5], stream.tlsFramer.Headers)
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, uint32(1001+len(record)), false, pendingTLSRecord(hello[8:]), at)))
	require.Empty(t, stream.tlsFramer.Handshake)
	require.Nil(t, stream.tlsFramer.Headers)
	require.Nil(t, stream.tlsFramer.HeaderRanges)
	require.Nil(t, stream.tlsFramer.HeaderPayloadEnds)
	// Both completed records are outside pending ownership after emission.
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1002, false, []byte{2}, at)))
	require.False(t, stream.integrityFailed)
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
	require.Equal(t, 2, count)
}

func TestTCPTLSHeadersAndPayloadSharePendingCapacity(t *testing.T) {
	r, _, _ := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	at := time.Unix(2500, 0)
	sequence := uint32(1001)
	observe := func(payload []byte) {
		record := pendingTLSRecord(payload)
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, sequence, false, record, at)))
		sequence += uint32(len(record))
	}
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 443, 1000, true, nil, at)))
	// The declared handshake remains incomplete while raw record headers
	// consume part of the existing pending TLS byte envelope.
	observe([]byte{1, 0x0f, 0xff, 0xfc})
	for remaining := maxReassembledApplicationBytes - 9; remaining > 0; {
		// Individual plaintext records stay within TLS framing limits;
		// the aggregate payload plus retained headers still fills the budget.
		n := min(remaining-5, 16*1024)
		require.Positive(t, n)
		observe([]byte(strings.Repeat("x", n)))
		remaining -= n + 5
	}
	stream := onlyApplicationStream(t, r)
	require.False(t, stream.integrityFailed)
	require.Equal(t, maxReassembledApplicationBytes, len(stream.tlsFramer.Handshake)+len(stream.tlsFramer.Headers))
	headerCount := len(stream.tlsFramer.HeaderPayloadEnds)
	observe(nil)
	require.False(t, stream.integrityFailed, "empty records have no pending payload ownership")
	require.Len(t, stream.tlsFramer.HeaderPayloadEnds, headerCount)
	observe([]byte("x"))
	require.True(t, stream.integrityFailed)
	require.Nil(t, stream.tlsFramer.Handshake)
	require.Nil(t, stream.tlsFramer.Headers)
	require.Nil(t, stream.tlsFramer.HeaderRanges)
	require.Nil(t, stream.tlsFramer.HeaderPayloadEnds)
	require.EqualValues(t, 1, r.Stats().ReassemblyAborts)
}
