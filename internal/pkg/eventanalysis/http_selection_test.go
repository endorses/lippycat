package eventanalysis

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/stretchr/testify/require"
)

func selectedHTTPRuntime(t *testing.T, cfg *HTTPConfig) (*Runtime, *events.Dispatcher, *memorySink) {
	t.Helper()
	producer, err := events.NewLiveProducer("http-selection")
	require.NoError(t, err)
	d, err := events.NewDispatcher(events.Config{QueueSize: 128, SinkQueueSize: 128, Producer: producer})
	require.NoError(t, err)
	sink := &memorySink{}
	require.NoError(t, d.Register(sink))
	r, err := New(Config{Dispatcher: d, HTTP: cfg, IncludeHTTPHeaders: true})
	require.NoError(t, err)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(func() { r.Close(); require.NoError(t, d.Close(context.Background())) })
	return r, d, sink
}

func httpSelectionProfile(selector HTTPMessageSelector) *HTTPConfig {
	return &HTTPConfig{Ports: []uint16{18080}, MaxHeaderBytes: 4096, Selector: selector}
}
func selectionEvents(t *testing.T, r *Runtime, d *events.Dispatcher, s *memorySink) []events.Event {
	t.Helper()
	r.EOF()
	require.NoError(t, d.Close(context.Background()))
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]events.Event(nil), s.events...)
}
func selectedHTTPs(all []events.Event) []events.HTTPEvent {
	var result []events.HTTPEvent
	for _, e := range all {
		if h, ok := e.(events.HTTPEvent); ok {
			result = append(result, h)
		}
	}
	return result
}

func TestHTTPSelectionConfigValidationAndOwnership(t *testing.T) {
	require.NoError(t, (*HTTPConfig)(nil).Validate())
	for _, cfg := range []*HTTPConfig{
		{}, {Ports: []uint16{0}, MaxHeaderBytes: 64},
		{Ports: []uint16{80}, MaxHeaderBytes: maxReassembledApplicationBytes + 1},
		{Ports: []uint16{80}, MaxHeaderBytes: 64, MaxBodySize: -1},
		{Ports: []uint16{80}, MaxHeaderBytes: 64, MaxBodySize: maxReassembledApplicationBytes + 1},
		{Ports: []uint16{80}, MaxHeaderBytes: 64, CaptureBody: true},
	} {
		require.Error(t, cfg.Validate())
	}
	cfg := httpSelectionProfile(nil)
	r, _, _ := selectedHTTPRuntime(t, cfg)
	cfg.Ports[0] = 25
	cfg.MaxHeaderBytes = 1
	require.True(t, r.configuredHTTPPort(18080))
	require.False(t, r.configuredHTTPPort(25))
	require.Equal(t, 4096, r.httpHeaderLimit())
}

func TestHTTPSelectionServerFirstConfiguredPortSplitAndFiles(t *testing.T) {
	for _, accept := range []bool{true, false} {
		t.Run(map[bool]string{true: "accept", false: "reject"}[accept], func(t *testing.T) {
			calls := 0
			cfg := httpSelectionProfile(HTTPMessageSelectorFunc(func(in HTTPMessageSelectionInput) bool {
				calls++
				require.True(t, in.Metadata.IsServer)
				require.Equal(t, 200, in.Metadata.StatusCode)
				require.Equal(t, "192.0.2.80", in.Source.String())
				require.Equal(t, "192.0.2.20", in.Destination.String())
				require.Equal(t, "he", in.Metadata.BodyPreview)
				require.Equal(t, 5, in.Metadata.BodySize)
				require.True(t, in.Metadata.BodyTruncated)
				return accept
			}))
			cfg.CaptureBody = true
			cfg.MaxBodySize = 2
			r, d, s := selectedHTTPRuntime(t, cfg)
			at := time.Unix(4000, 0)
			observe := func(seq uint32, payload string) {
				require.NoError(t, r.ObservePacket(Source{NodeID: "server-first"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", true, seq, 0, "A", payload, at, 18080)))
			}
			observe(501, "H")
			require.Zero(t, calls)
			observe(502, "TTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello")
			all := selectionEvents(t, r, d, s)
			require.Equal(t, 1, calls)
			require.Len(t, selectedHTTPs(all), map[bool]int{true: 1, false: 0}[accept])
			files := 0
			conns := 0
			for _, e := range all {
				switch e := e.(type) {
				case events.FileMetadataEvent:
					files++
					require.EqualValues(t, 5, e.SeenBytes)
				case events.ConnEvent:
					conns++
				}
			}
			if accept {
				require.Equal(t, 1, files)
			} else {
				require.Zero(t, files)
			}
			require.Positive(t, conns, "selection must preserve independent connection accounting")
		})
	}
}

func TestHTTPSelectionCoalescedRejectedRequestStillAuthorizesHEADResponse(t *testing.T) {
	cfg := httpSelectionProfile(HTTPMessageSelectorFunc(func(in HTTPMessageSelectionInput) bool {
		return in.Metadata.IsServer && in.Metadata.Host == "allowed.test"
	}))
	r, d, s := selectedHTTPRuntime(t, cfg)
	at := time.Unix(4100, 0)
	seq := [2]uint32{101, 501}
	observe := func(reverse bool, payload string) {
		i := 0
		if reverse {
			i = 1
		}
		require.NoError(t, r.ObservePacket(Source{NodeID: "association"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", reverse, seq[i], 0, "A", payload, at, 18080)))
		seq[i] += uint32(len(payload))
	}
	observe(false, "HEAD /head HTTP/1.1\r\nHost: allowed.test\r\n\r\nGET /next HTTP/1.1\r\nHost: rejected.test\r\n\r\n")
	observe(true, "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nend")
	got := selectedHTTPs(selectionEvents(t, r, d, s))
	require.Len(t, got, 2)
	require.Equal(t, "HEAD", got[1].Method)
	require.Equal(t, "/head", got[1].URI)
	require.Zero(t, got[1].ResponseBodyLength)
}

func TestHTTPSelectionBoundedChunkedKeywordAndNextMessage(t *testing.T) {
	for _, tc := range []struct {
		name        string
		capture     bool
		limit, want int
	}{{"disabled", false, 0, 0}, {"bounded", true, 3, 0}, {"enabled", true, 16, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := httpSelectionProfile(HTTPMessageSelectorFunc(func(in HTTPMessageSelectionInput) bool { return strings.Contains(in.Metadata.BodyPreview, "needle") }))
			cfg.CaptureBody = tc.capture
			cfg.MaxBodySize = tc.limit
			r, d, s := selectedHTTPRuntime(t, cfg)
			at := time.Unix(4200, 0)
			seq := uint32(501)
			for _, part := range []string{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nnee", "\r\n3\r\ndle\r\n0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nend"} {
				require.NoError(t, r.ObservePacket(Source{NodeID: "keyword"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", true, seq, 0, "A", part, at, 18080)))
				seq += uint32(len(part))
			}
			got := selectedHTTPs(selectionEvents(t, r, d, s))
			require.Len(t, got, tc.want)
			if len(got) > 0 {
				require.EqualValues(t, 6, got[0].ResponseBodyLength)
			}
		})
	}
}

func TestHTTPSelectionEOFRechecksCurrentRightsAndMetadataCannotBypass(t *testing.T) {
	allowed := true
	calls := 0
	cfg := httpSelectionProfile(HTTPMessageSelectorFunc(func(in HTTPMessageSelectionInput) bool { calls++; return allowed }))
	r, d, s := selectedHTTPRuntime(t, cfg)
	require.NoError(t, r.ObserveCaptured(Source{NodeID: "transported"}, []*data.CapturedPacket{{TimestampNs: time.Unix(4300, 0).UnixNano(), Metadata: &data.PacketMetadata{SrcIp: "192.0.2.80", DstIp: "192.0.2.20", SrcPort: 18080, DstPort: 40000, Transport: "tcp", Http: &data.HTTPMetadata{IsServer: true, StatusCode: 200}}}}))
	require.Zero(t, calls, "unframed transported metadata cannot enter selector")
	require.NoError(t, r.ObservePacket(Source{NodeID: "close-body"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", true, 501, 0, "A", "HTTP/1.1 200 OK\r\n\r\nbody", time.Unix(4301, 0), 18080)))
	require.Zero(t, calls, "close-delimited message is incomplete before EOF")
	allowed = false
	all := selectionEvents(t, r, d, s)
	require.Equal(t, 1, calls)
	require.Empty(t, selectedHTTPs(all))
	for _, e := range all {
		require.NotEqual(t, events.KindFileMetadata, e.Kind())
		require.NotEqual(t, events.KindFileContent, e.Kind())
	}
}

func TestHTTPSelectionDoesNotJoinKeywordAcrossCoalescedOwners(t *testing.T) {
	cfg := httpSelectionProfile(HTTPMessageSelectorFunc(func(in HTTPMessageSelectionInput) bool { return strings.Contains(in.Metadata.BodyPreview, "needle") }))
	cfg.CaptureBody = true
	cfg.MaxBodySize = 16
	r, d, s := selectedHTTPRuntime(t, cfg)
	payload := "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nneeHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ndle"
	require.NoError(t, r.ObservePacket(Source{NodeID: "separate-owners"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", true, 501, 0, "A", payload, time.Unix(4400, 0), 18080)))
	require.Empty(t, selectedHTTPs(selectionEvents(t, r, d, s)))
}

func TestHTTPSelectionConfiguredHeaderBoundAndPortPrecedence(t *testing.T) {
	for _, port := range []uint16{18080, 22, 25, 443} {
		for _, oversized := range []bool{false, true} {
			t.Run(fmt.Sprintf("port%d/oversized%t", port, oversized), func(t *testing.T) {
				cfg := httpSelectionProfile(HTTPMessageSelectorFunc(func(in HTTPMessageSelectionInput) bool { return true }))
				cfg.Ports = []uint16{port}
				cfg.MaxHeaderBytes = 64
				r, d, s := selectedHTTPRuntime(t, cfg)
				payload := "HTTP/1.1 204 No Content\r\n\r\n"
				if oversized {
					payload = "HTTP/1.1 204 No Content\r\nX-Long: " + strings.Repeat("a", 64) + "\r\n\r\n"
				}
				at := time.Unix(4500, 0)
				for i, part := range []string{payload[:1], payload[1:]} {
					seq := uint32(501)
					if i == 1 {
						seq++
					}
					require.NoError(t, r.ObservePacket(Source{NodeID: "ports"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", true, seq, 0, "A", part, at, port)))
				}
				got := selectedHTTPs(selectionEvents(t, r, d, s))
				if oversized {
					require.Empty(t, got)
				} else {
					require.Len(t, got, 1)
					require.EqualValues(t, 204, got[0].StatusCode)
				}
			})
		}
	}
}

func TestHTTPSelectionExplicitPortsRestrictOutputWithoutSelector(t *testing.T) {
	for _, port := range []uint16{80, 18080} {
		t.Run(fmt.Sprintf("port%d", port), func(t *testing.T) {
			r, d, s := selectedHTTPRuntime(t, httpSelectionProfile(nil))
			payload := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"
			require.NoError(t, r.ObservePacket(Source{NodeID: "port-scope"}, inventoryTCPPacket(t, "192.0.2.20", "192.0.2.80", true, 501, 0, "A", payload, time.Unix(4600, 0), port)))
			all := selectionEvents(t, r, d, s)
			httpCount, fileCount, connCount := 0, 0, 0
			for _, e := range all {
				switch e.Kind() {
				case events.KindHTTP:
					httpCount++
				case events.KindFileMetadata, events.KindFileContent:
					fileCount++
				case events.KindConn:
					connCount++
				}
			}
			if port == 18080 {
				require.Equal(t, 1, httpCount)
				require.Positive(t, fileCount)
			} else {
				require.Zero(t, httpCount)
				require.Zero(t, fileCount)
			}
			require.Positive(t, connCount, "configured HTTP ports must not suppress independent connection observations")
		})
	}
}
