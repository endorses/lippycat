//go:build processor || tap || all

package processor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func processorHTTPProfile(port uint16) *eventanalysis.HTTPConfig {
	return &eventanalysis.HTTPConfig{Ports: []uint16{port}, MaxHeaderBytes: 4096, MaxRetainedBytes: 64 << 20}
}

func TestHTTPAnalysisProcessorValidationBeforeSideEffects(t *testing.T) {
	for _, profile := range []*eventanalysis.HTTPConfig{
		{},
		{Ports: []uint16{0}, MaxHeaderBytes: 4096},
		{Ports: []uint16{80}, MaxHeaderBytes: 4096, CaptureBody: true},
		{Ports: []uint16{80}, MaxHeaderBytes: 4096, MaxBodySize: -1},
		{Ports: []uint16{80}, MaxHeaderBytes: 4096, MaxRetainedBytes: 1},
	} {
		t.Run(fmt.Sprintf("%+v", profile), func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "unopened")
			p, err := New(Config{HTTPAnalysis: profile, ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(root, "filters.yaml"), WriteFile: filepath.Join(root, "output.pcap"),
				LogConfig: &StructuredLogConfig{Enabled: true, Directory: filepath.Join(root, "logs"), Streams: []string{"http"}, Format: "json"}})
			require.Nil(t, p)
			require.ErrorContains(t, err, "HTTP analysis configuration")
			_, err = os.Stat(root)
			require.ErrorIs(t, err, os.ErrNotExist, "invalid analysis must not create a filter store, output, or log directory")
		})
	}
}

func processorHTTPEvents(t *testing.T, profile *eventanalysis.HTTPConfig) (*Processor, *collectingSink) {
	t.Helper()
	p, err := newTestProcessor(t, Config{ProcessorID: "http-analysis", ListenAddr: "127.0.0.1:0", HTTPAnalysis: profile})
	require.NoError(t, err)
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindHTTP, events.KindFileMetadata))
	require.NoError(t, p.eventDispatcher.Start(context.Background()))
	return p, sink
}

// processorHTTPResponse uses only physical TCP bytes and neutral metadata.
// Configured ports, rather than sender application hints, must select HTTP.
func processorHTTPResponse(t *testing.T, port uint16, seq uint32, payload string, at time.Time) *data.CapturedPacket {
	t.Helper()
	info, err := eventfixture.SSHSegment(false, layers.TCP{SrcPort: layers.TCPPort(port), DstPort: 40000, Seq: seq, ACK: true}, []byte(payload), at)
	require.NoError(t, err)
	return &data.CapturedPacket{Data: info.Packet.Data(), LinkType: uint32(info.LinkType), TimestampNs: at.UnixNano(), CaptureLength: uint32(len(info.Packet.Data())), OriginalLength: uint32(len(info.Packet.Data())), InterfaceName: "http-test",
		Metadata: &data.PacketMetadata{Protocol: "TCP", Transport: "tcp", SrcIp: "192.0.2.20", DstIp: "192.0.2.10", SrcPort: uint32(port), DstPort: 40000}}
}

func completedProcessorHTTPEvents(t *testing.T, p *Processor, sink *collectingSink) []events.Event {
	t.Helper()
	p.eventRuntime.EOF()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, p.eventDispatcher.Flush(ctx))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	return append([]events.Event(nil), sink.events...)
}

func TestHTTPAnalysisProcessorOwnsProfileBeforeDeferredRuntime(t *testing.T) {
	profile := processorHTTPProfile(18443)
	profile.CaptureBody, profile.MaxBodySize = true, 6
	p, err := newTestProcessor(t, Config{ProcessorID: "owned-http", ListenAddr: "127.0.0.1:0", HTTPAnalysis: profile})
	require.NoError(t, err)
	require.Nil(t, p.eventRuntime, "the test must mutate caller state before analysis initialization")
	profile.Ports[0], profile.MaxHeaderBytes, profile.MaxRetainedBytes = 25, 1, 1
	profile.CaptureBody, profile.MaxBodySize = false, 0
	require.Equal(t, []uint16{18443}, p.config.HTTPAnalysis.Ports)
	require.Equal(t, 4096, p.config.HTTPAnalysis.MaxHeaderBytes)
	require.EqualValues(t, 64<<20, p.config.HTTPAnalysis.MaxRetainedBytes)
	require.True(t, p.config.HTTPAnalysis.CaptureBody)
	require.Equal(t, 6, p.config.HTTPAnalysis.MaxBodySize)
	sink := &collectingSink{}
	require.NoError(t, p.RegisterEventSink(sink, events.KindHTTP))
	require.NoError(t, p.eventDispatcher.Start(context.Background()))
	p.emitProtocolEvents("source", []*data.CapturedPacket{processorHTTPResponse(t, 18443, 501, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nneedle", eventfixture.BaseTime)})
	got := completedProcessorHTTPEvents(t, p, sink)
	require.Len(t, got, 1)
	require.IsType(t, events.HTTPEvent{}, got[0])
}

func TestHTTPAnalysisProcessorConfiguredPortsAndBoundedBodySelection(t *testing.T) {
	for _, port := range []uint16{443, 8443, 18080} {
		for _, tc := range []struct {
			name    string
			capture bool
			limit   int
			want    int
		}{{"disabled", false, 0, 0}, {"bounded", true, 3, 0}, {"complete", true, 6, 1}} {
			t.Run(fmt.Sprintf("%d/%s", port, tc.name), func(t *testing.T) {
				profile := processorHTTPProfile(port)
				profile.CaptureBody, profile.MaxBodySize = tc.capture, tc.limit
				calls := 0
				profile.Selector = eventanalysis.HTTPMessageSelectorFunc(func(input eventanalysis.HTTPMessageSelectionInput) bool {
					calls++
					require.True(t, input.Metadata.IsServer)
					require.Equal(t, 200, input.Metadata.StatusCode)
					require.Equal(t, "192.0.2.20", input.Source.String())
					require.Equal(t, 6, input.Metadata.BodySize)
					require.Equal(t, "needle"[:tc.limit], input.Metadata.BodyPreview)
					require.Equal(t, tc.limit < 6, input.Metadata.BodyTruncated)
					return strings.Contains(input.Metadata.BodyPreview, "needle")
				})
				p, sink := processorHTTPEvents(t, profile)
				first := "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nContent-Type: text/plain\r\n\r\nnee"
				p.emitProtocolEvents("source", []*data.CapturedPacket{processorHTTPResponse(t, port, 501, first, eventfixture.BaseTime)})
				require.Zero(t, calls, "incomplete bodies must not satisfy completed selection")
				p.emitProtocolEvents("source", []*data.CapturedPacket{processorHTTPResponse(t, port, 501+uint32(len(first)), "dle", eventfixture.BaseTime.Add(time.Millisecond))})
				got := completedProcessorHTTPEvents(t, p, sink)
				require.Equal(t, 1, calls)
				counts := map[events.Kind]int{}
				for _, event := range got {
					counts[event.Kind()]++
					require.True(t, events.HasValidDeliveryIdentity(event.Envelope()))
				}
				require.Equal(t, tc.want, counts[events.KindHTTP])
				require.Equal(t, tc.want, counts[events.KindFileMetadata], "file observations must share completed HTTP selection")
			})
		}
	}
}

func TestHTTPAnalysisProcessorProfilesHaveIndependentEventIdentity(t *testing.T) {
	var sessions []string
	for _, limit := range []int{0, 6} {
		profile := processorHTTPProfile(18080)
		profile.CaptureBody, profile.MaxBodySize = limit > 0, limit
		p, sink := processorHTTPEvents(t, profile)
		p.emitProtocolEvents("same-source", []*data.CapturedPacket{processorHTTPResponse(t, 18080, 501, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nneedle", eventfixture.BaseTime)})
		for _, event := range completedProcessorHTTPEvents(t, p, sink) {
			if _, ok := event.(events.HTTPEvent); ok {
				sessions = append(sessions, event.Envelope().ProducerSessionID)
			}
		}
	}
	require.Len(t, sessions, 2)
	require.NotEmpty(t, sessions[0])
	require.NotEqual(t, sessions[0], sessions[1], "new immutable analysis profiles belong to fresh processor producer lifetimes")
}
