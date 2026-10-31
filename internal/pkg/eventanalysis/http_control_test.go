package eventanalysis

import (
	"context"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/stretchr/testify/require"
)

func controlledHTTPEvents(t *testing.T, steps [][2]string) []events.HTTPEvent {
	t.Helper()
	r, dispatcher, sink := testRuntime(t, 64)
	source := Source{NodeID: "http-control"}
	at := time.Unix(2000, 0)
	seq := [2]uint32{101, 501}
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", false, 100, 0, "S", "", at)))
	require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", true, 500, 0, "SA", "", at)))
	for i, step := range steps {
		index := 0
		if step[0] == "server" {
			index = 1
		}
		require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", index == 1, seq[index], 0, "A", step[1], at.Add(time.Duration(i)*time.Second))))
		seq[index] += uint32(len(step[1]))
	}
	r.EOF()
	require.NoError(t, dispatcher.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	var result []events.HTTPEvent
	for _, e := range sink.events {
		if e, ok := e.(events.HTTPEvent); ok {
			result = append(result, e)
		}
	}
	return result
}

func TestHTTPControlEventHEADInformationalAndNextResponse(t *testing.T) {
	got := controlledHTTPEvents(t, [][2]string{
		{"client", "HEAD /head HTTP/1.1\r\nHost: captured.test\r\n\r\n"},
		{"server", "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n"},
		{"client", "GET /next HTTP/1.1\r\n\r\n"},
		{"server", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nend"},
	})
	require.Len(t, got, 5)
	require.Equal(t, "HEAD", got[1].Method)
	require.Equal(t, "HEAD", got[2].Method)
	require.Equal(t, "captured.test", got[2].Host)
	require.Equal(t, "/head", got[2].URI)
	require.Zero(t, got[2].ResponseBodyLength)
	require.Equal(t, "GET", got[4].Method)
	require.Equal(t, "/next", got[4].URI)
	require.EqualValues(t, 3, got[4].ResponseBodyLength)
}

func TestHTTPControlEventPartialResponseCannotAcquireLaterRequest(t *testing.T) {
	got := controlledHTTPEvents(t, [][2]string{
		{"server", "HTTP/1.1 200 OK\r\nContent-Length: "},
		{"client", "HEAD /later HTTP/1.1\r\n\r\n"},
		{"server", "3\r\n\r\nabcHTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n"},
	})
	require.Len(t, got, 3)
	require.Empty(t, got[1].Method)
	require.EqualValues(t, 3, got[1].ResponseBodyLength)
	require.Equal(t, "HEAD", got[2].Method)
	require.Zero(t, got[2].ResponseBodyLength)
}

func TestHTTPControlEventTunnelBytesAreOpaque(t *testing.T) {
	for _, pair := range [][2]string{
		{"CONNECT endpoint.test:443 HTTP/1.1\r\n\r\n", "HTTP/1.1 200 Connection Established\r\nContent-Length: 999\r\n\r\n"},
		{"GET /switch HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: custom\r\n\r\n", "HTTP/1.1 101 Switching Protocols\r\n\r\n"},
	} {
		forged := "GET /forged HTTP/1.1\r\nHost: tunnel.test\r\n\r\n"
		got := controlledHTTPEvents(t, [][2]string{{"client", pair[0] + forged}, {"server", pair[1] + "HTTP/1.1 204 No Content\r\n\r\n"}, {"client", forged}})
		require.Len(t, got, 2)
		require.NotEqual(t, "/forged", got[0].URI)
		require.Zero(t, got[1].ResponseBodyLength)
	}
}

func TestHTTPControlEventRejectedCONNECTResumesCapturedClientPrefix(t *testing.T) {
	got := controlledHTTPEvents(t, [][2]string{
		{"client", "CONNECT endpoint.test:443 HTTP/1.1\r\n\r\nGET /retry HTTP/1.1\r\n\r\n"},
		{"server", "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"},
		{"server", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"},
	})
	require.Len(t, got, 4)
	require.Equal(t, "CONNECT", got[1].Method)
	require.Equal(t, "/retry", got[2].URI)
	require.Equal(t, "GET", got[3].Method)
	require.EqualValues(t, 2, got[3].ResponseBodyLength)
}

func TestHTTPControlEventRequestAuthoritySurvivesRequestEmission(t *testing.T) {
	for _, completed := range []bool{false, true} {
		r, dispatcher, sink := testRuntime(t, 64)
		source := Source{NodeID: "http-control"}
		at := time.Unix(2100, 0)
		observe := func(reverse bool, seq uint32, flags, payload string) {
			require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, seq, 0, flags, payload, at)))
		}
		observe(false, 100, "S", "")
		observe(true, 500, "SA", "")
		request := "HEAD /pending HTTP/1.1\r\n\r\n"
		observe(false, 101, "A", request)
		stream := onlyApplicationStream(t, r)
		require.Empty(t, stream.buffer)
		if completed {
			observe(true, 501, "A", "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n")
		}
		observe(false, 101, "A", "X"+request[1:])
		require.Equal(t, !completed, stream.integrityFailed, "method authority must remain comparable only while its response depends on it")
		if !completed {
			observe(true, 501, "A", "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n")
		}
		r.EOF()
		require.NoError(t, dispatcher.Close(context.Background()))
		sink.mu.Lock()
		count := 0
		for _, e := range sink.events {
			if _, ok := e.(events.HTTPEvent); ok {
				count++
			}
		}
		sink.mu.Unlock()
		if completed {
			require.Equal(t, 2, count)
		} else {
			require.Equal(t, 1, count)
		}
	}
}

func TestHTTPControlEventPendingCONNECTIgnoresUnrelatedProtocolHint(t *testing.T) {
	r, dispatcher, sink := testRuntime(t, 64)
	source := Source{NodeID: "nondefault-http"}
	at := time.Unix(2200, 0)
	request := "CONNECT endpoint.test:443 HTTP/1.1\r\n\r\n"
	observe := func(reverse bool, seq uint32, payload, hint string) {
		info := inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, seq, 0, "A", payload, at, 18080)
		metadata := protocolmeta.Enrich(info.Packet, nil, false)
		metadata.Protocol = hint
		require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{{Data: info.Packet.Data(), TimestampNs: at.UnixNano(), LinkType: uint32(info.LinkType), Metadata: metadata}}))
	}
	observe(false, 101, request, "http")
	observe(false, 101+uint32(len(request)), "MAIL FROM:<tunnel@example.test>\r\n", "smtp")
	observe(true, 501, "HTTP/1.1 200 Connection Established\r\n\r\n", "http")
	require.Zero(t, r.Stats().ReassemblyAborts)
	r.EOF()
	require.NoError(t, dispatcher.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	httpCount := 0
	for _, e := range sink.events {
		require.NotEqual(t, events.KindSMTP, e.Kind(), "tunnel bytes cannot change the committed HTTP owner")
		if _, ok := e.(events.HTTPEvent); ok {
			httpCount++
		}
	}
	require.Equal(t, 2, httpCount)
}

func TestHTTPControlEventAbandonedRequestReleasesAuthorityAfterResponse(t *testing.T) {
	r, dispatcher, _ := testRuntime(t, 64)
	source := Source{NodeID: "bounded-http"}
	at := time.Unix(2300, 0)
	observe := func(reverse bool, seq uint32, flags, payload string) {
		require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, seq, 0, flags, payload, at)))
	}
	observe(false, 100, "S", "")
	observe(true, 500, "SA", "")
	observe(false, 101, "A", "POST /large HTTP/1.1\r\nContent-Length: 1048576\r\n\r\n")
	stream := onlyApplicationStream(t, r)
	require.True(t, stream.httpFramingLost)
	require.Positive(t, stream.httpControl.RetainedBytes(), "captured request method remains authority for independent response")
	observe(true, 501, "A", "HTTP/1.1 204 No Content\r\n\r\n")
	require.Zero(t, stream.httpControl.RetainedBytes(), "abandoned request work must not wait for an impossible parser acknowledgment")
	r.EOF()
	require.NoError(t, dispatcher.Close(context.Background()))
}

func TestHTTPControlEventResponsePreservesRequestEvidenceFlags(t *testing.T) {
	for _, deferred := range []bool{false, true} {
		for _, filtered := range []bool{false, true} {
			r, dispatcher, sink := testRuntime(t, 64)
			base := Source{NodeID: "http-provenance"}
			at := time.Unix(2400, 0)
			observe := func(source Source, reverse bool, seq uint32, flags, payload string) {
				require.NoError(t, r.ObservePacket(source, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, seq, 0, flags, payload, at)))
			}
			observe(base, false, 100, "S", "")
			observe(base, true, 500, "SA", "")
			sequence := uint32(101)
			if deferred {
				connect := "CONNECT endpoint.test:443 HTTP/1.1\r\n\r\n"
				observe(base, false, sequence, "A", connect)
				sequence += uint32(len(connect))
			}
			requestSource := base
			requestSource.Partial = !filtered
			if filtered {
				requestSource.CaptureScope = events.CaptureScopeFiltered
			}
			observe(requestSource, false, sequence, "A", "GET /derived HTTP/1.1\r\nHost: request.test\r\n\r\n")
			at = at.Add(time.Second)
			response := "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
			if deferred {
				response = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n" + response
			}
			observe(base, true, 501, "A", response)
			r.EOF()
			require.NoError(t, dispatcher.Close(context.Background()))
			sink.mu.Lock()
			responses := 0
			for _, event := range sink.events {
				if http, ok := event.(events.HTTPEvent); ok && http.StatusCode == 200 {
					responses++
					require.Equal(t, "GET", http.Method)
					require.Equal(t, "/derived", http.URI)
					require.True(t, http.Envelope().Partial)
					require.Equal(t, at, http.Envelope().Timestamp, "request flags must not replace response completion time")
					if filtered {
						require.Equal(t, events.CaptureScopeFiltered, http.Envelope().CaptureScope)
					}
				}
			}
			sink.mu.Unlock()
			require.Equal(t, 1, responses)
		}
	}
}
