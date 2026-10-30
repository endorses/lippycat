package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

func TestTCPIntegrityRetainedConflictDoesNotCompleteHTTPAtEOF(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 64)
	source := Source{NodeID: "node", CaptureSource: "capture", CaptureEpoch: "epoch"}
	now := time.Unix(500, 0)
	observe := func(seq uint32, syn bool, text string) {
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 80, 40000, seq, syn, []byte(text), now)))
	}
	body := "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello"
	observe(1000, true, "")
	observe(1001, false, body)
	var old *applicationStream
	for _, stream := range r.activeTCPFlows {
		old = stream
	}
	require.NotNil(t, old)
	require.NotNil(t, old.httpCloseBody)
	next := 1001 + uint32(len(body))
	observe(next+8, false, "ORIGINAL")
	observe(next+8, false, "CONFLICT")
	require.True(t, old.integrityFailed, "a conflict with no delivered SG must still clear semantic state")
	require.Nil(t, old.httpCloseBody)
	require.Nil(t, old.buffer)
	require.Nil(t, old.bufferStorage)
	require.Nil(t, old.marks)
	require.EqualValues(t, 1, r.Stats().ReassemblyAborts)
	require.EqualValues(t, 1, r.tcpAssembler.LimitStats().ConflictingOverlapEvents)
	require.Len(t, r.activeTCPFlows, 1, "failed generation keeps its existing admission barrier")
	observe(next, false, "12345678")
	observe(next+16, false, "HTTP/1.0 200 OK\r\n\r\nforged")
	// A distinct opening SYN creates a new interpreter rather than reviving the old one.
	observe(9000, true, "")
	observe(9001, false, "HTTP/1.1 204 No Content\r\n\r\n")
	r.EOF()
	require.NoError(t, dispatcher.Flush(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var http []events.HTTPEvent
	for _, event := range sink.events {
		if e, ok := event.(events.HTTPEvent); ok {
			http = append(http, e)
		}
	}
	require.Len(t, http, 1, "failure must not emit the earlier close-delimited response at normal EOF")
	require.EqualValues(t, 204, http[0].StatusCode)
	require.EqualValues(t, 1, r.Stats().ReassemblyAborts)
}

func TestTCPIntegrityGapDoesNotCompleteCloseDelimitedHTTP(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	now := time.Unix(600, 0)
	prefix := "HTTP/1.0 200 OK\r\n\r\nhello"
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 80, 40000, 1000, true, nil, now)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 80, 40000, 1001, false, []byte(prefix), now)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 80, 40000, 1001+uint32(len(prefix))+8, false, []byte("aftergap"), now)))
	r.EOF()
	require.NoError(t, dispatcher.Flush(context.Background()))
	require.EqualValues(t, 1, r.Stats().ReassemblyAborts)
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, event := range sink.events {
		require.NotEqual(t, events.KindHTTP, event.Kind())
	}
}

func TestTCPIntegrityIdenticalRetainedRetransmissionCompletesOnce(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	now := time.Unix(700, 0)
	prefix := "GET /ok HTTP/1.1\r\nHost: "
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 80, 1000, true, nil, now)))
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 80, 1001, false, []byte(prefix), now)))
	tailSeq := 1001 + uint32(len(prefix)) + 8
	for range 2 {
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 80, tailSeq, false, []byte("test\r\n\r\n"), now)))
	}
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 80, tailSeq-8, false, []byte("example."), now)))
	r.EOF()
	require.NoError(t, dispatcher.Flush(context.Background()))
	require.Zero(t, r.Stats().ReassemblyAborts)
	require.Zero(t, r.tcpAssembler.LimitStats().ConflictingOverlapEvents)
	sink.mu.Lock()
	defer sink.mu.Unlock()
	count := 0
	for _, event := range sink.events {
		if e, ok := event.(events.HTTPEvent); ok {
			count++
			require.Equal(t, "example.test", e.Host)
		}
	}
	require.Equal(t, 1, count)
}

func TestTCPIntegritySYNDataRetransmissionAcrossSequenceWrap(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 64)
	source := Source{NodeID: "node"}
	now := time.Unix(800, 0)
	prefix := "GET /wrap HTTP/1.1\r\nHost: "
	for range 2 {
		require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 80, ^uint32(0), true, []byte(prefix), now)))
	}
	require.NoError(t, r.ObservePacket(source, tcpPacket(t, 40000, 80, uint32(len(prefix)), false, []byte("example.test\r\n\r\n"), now)))
	r.EOF()
	require.NoError(t, dispatcher.Flush(context.Background()))
	require.Zero(t, r.Stats().ReassemblyAborts)
	sink.mu.Lock()
	defer sink.mu.Unlock()
	count := 0
	for _, event := range sink.events {
		if e, ok := event.(events.HTTPEvent); ok {
			count++
			require.Equal(t, "/wrap", e.URI)
		}
	}
	require.Equal(t, 1, count)
}
