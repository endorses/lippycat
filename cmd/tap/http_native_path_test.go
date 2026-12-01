//go:build tap || all

package tap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/filtering"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/payloadbudget"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type tapHTTPTestPart struct {
	server      bool
	payload     string
	shortRecord bool
}

func tapNativeHTTPInput(t *testing.T, path string, port int, parts []tapHTTPTestPart) ([][]byte, []time.Time) {
	t.Helper()
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	sequence := [2]uint32{1000, 9000}
	var frames [][]byte
	var timestamps []time.Time
	for i, part := range append([]tapHTTPTestPart{{}}, parts...) {
		src, dst := net.IPv4(192, 0, 2, 1), net.IPv4(192, 0, 2, 2)
		sport, dport := layers.TCPPort(42000), layers.TCPPort(port)
		direction := 0
		if part.server {
			src, dst, sport, dport, direction = dst, src, dport, sport, 1
		}
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 6}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: src, DstIP: dst}
		tcp := &layers.TCP{SrcPort: sport, DstPort: dport, Seq: sequence[direction], SYN: i == 0, ACK: i != 0, Window: 65535}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		buffer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, tcp, gopacket.Payload(part.payload)))
		frame := append([]byte(nil), buffer.Bytes()...)
		at := time.Unix(100+int64(i), 456789)
		length := len(frame)
		if part.shortRecord {
			length += 16 // The TCP request is decodable, but the capture record is short.
		}
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: length}, frame))
		frames, timestamps = append(frames, frame), append(timestamps, at)
		sequence[direction] += uint32(len(part.payload))
		if i == 0 {
			sequence[direction]++
		}
	}
	require.NoError(t, file.Close())
	return frames, timestamps
}

func tapNativeHTTPConfig(port int, content httpcapture.ContentFilterConfig) tapHTTPConfig {
	return tapHTTPConfig{Ports: []int{port}, CaptureBody: content.CaptureBody, MaxBodySize: 65536, BufferBytes: 64 << 20, MaxSessions: 4, MaxHeaderBytes: 4096, Content: content}
}

func tapHTTPTestRuntime(t *testing.T, config processor.Config, input string, originals [][]byte, passes uint32, quota bool) *tapRuntime {
	t.Helper()
	runtime, err := newTapRuntime(config, "", protocolcatalog.MustLookup("http"), tapRuntimeHooks{ApplicationIPSelectors: true, HTTPSelection: true, ConfigureSourceConfig: func(c *source.LocalSourceConfig) {
		c.Interfaces, c.OfflineFiles = nil, []string{input}
		c.Snaplen, c.BatchSize, c.BufferSize, c.BatchBuffer = 0, 100, 16, 1
		c.BatchTimeout = time.Hour
		if passes != 0 {
			c.OfflinePasses = &passes
		}
		if quota {
			c.ForwardingPayloadBytes = 0
			for _, frame := range originals {
				c.ForwardingPayloadBytes = max(c.ForwardingPayloadBytes, uint64(len(frame)))
			}
		}
	}})
	require.NoError(t, err)
	t.Cleanup(runtime.appFilter.Close)
	t.Cleanup(func() { require.NoError(t, runtime.processor.Shutdown()) })
	return runtime
}

type tapHTTPBoundaryOwner struct {
	*tapHTTPNativeOwner
	after func(capture.PacketInfo)
}

func (p *tapHTTPBoundaryOwner) ProcessPacket(info capture.PacketInfo) bool {
	result := p.tapHTTPNativeOwner.ProcessPacket(info)
	p.after(info)
	return result
}

func tapHTTPObservedPass(runtime *tapRuntime, effective tapHTTPConfig, after func(capture.PacketInfo), observed **httpcapture.HTTPPacketProcessor) tapCapturePassFactory {
	return func(ctx context.Context) (tapCapturePass, error) {
		cfg, err := effective.streamProcessorConfig(runtime.sourceConfig.BufferSize)
		if err != nil {
			return tapCapturePass{}, err
		}
		provider := hunter.NewHTTPPacketSelectionProvider(runtime.appFilter, func(info capture.PacketInfo, metadata *data.PacketMetadata, validate func(*pipeline.PacketEnvelope) bool, release func()) error {
			err := runtime.localSource.PublishRetainedPacket(info, metadata, validate, release)
			if errors.Is(err, source.ErrRetainedSelectionRejected) {
				return errors.Join(httpcapture.ErrHTTPSelectionRejected, err)
			}
			return err
		}, runtime.localSource.RecordNativeAnalysisLoss)
		create := func(ctx context.Context) (*httpcapture.HTTPPacketProcessor, error) {
			return httpcapture.NewHTTPPacketProcessor(ctx, provider, httpcapture.NewContentFilter(effective.Content), cfg)
		}
		core, err := create(ctx)
		if err != nil {
			return tapCapturePass{}, err
		}
		*observed = core
		owner := &tapHTTPBoundaryOwner{tapHTTPNativeOwner: &tapHTTPNativeOwner{processor: core, create: create}, after: after}
		if err := runtime.localSource.SetReportingNativePacketProcessor(owner); err != nil {
			core.Close()
			return tapCapturePass{}, err
		}
		return tapCapturePass{Close: owner.close}, nil
	}
}

func TestTapNativeHTTPOriginalSelection(t *testing.T) {
	request := "POST /api/item?x=1 HTTP/1.1\r\nHost: LOCALHOST:443\r\nUser-Agent: Agent/1\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\nneedle"
	split := []tapHTTPTestPart{{payload: request[:19]}, {payload: request[19:]}}
	allFields := httpcapture.ContentFilterConfig{HostPatterns: []string{"localhost"}, URLPatterns: []string{"/api/*"}, Methods: []string{"POST"}, UserAgentPatterns: []string{"Agent/*"}, ContentTypePatterns: []string{"text/plain"}, Keywords: []string{"needle"}, CaptureBody: true}
	for _, tc := range []struct {
		name, policy, remote string
		kind                 management.FilterType
		content              httpcapture.ContentFilterConfig
		parts                []tapHTTPTestPart
		want                 []int
		port, bodyLimit      int
		passes               uint32
		withdraw, readd      bool
		quota                bool
	}{
		{name: "all local groups on custom port", policy: "allow", content: allFields, want: []int{1, 2}},
		{name: "plaintext HTTP on TLS default port", policy: "allow", content: allFields, port: 443, want: []int{1, 2}},
		{name: "two independent passes", policy: "allow", content: allFields, passes: 2, want: []int{1, 2}},
		{name: "no-filter deny remains mandatory", policy: "deny", content: allFields},
		{name: "local host miss", policy: "allow", content: httpcapture.ContentFilterConfig{HostPatterns: []string{"other.test"}}},
		{name: "local path miss", policy: "allow", content: httpcapture.ContentFilterConfig{URLPatterns: []string{"/other/*"}}},
		{name: "local method miss", policy: "allow", content: httpcapture.ContentFilterConfig{Methods: []string{"GET"}}},
		{name: "local user agent miss", policy: "allow", content: httpcapture.ContentFilterConfig{UserAgentPatterns: []string{"Other/*"}}},
		{name: "local content type miss", policy: "allow", content: httpcapture.ContentFilterConfig{ContentTypePatterns: []string{"application/json"}}},
		{name: "keyword body disabled", policy: "allow", content: httpcapture.ContentFilterConfig{Keywords: []string{"needle"}}},
		{name: "keyword past preview boundary", policy: "allow", content: allFields, bodyLimit: 3},
		{name: "keyword exact preview boundary", policy: "allow", content: allFields, bodyLimit: 6, want: []int{1, 2}},
		{name: "remote host and local conjunction", policy: "deny", remote: "localhost", kind: management.FilterType_FILTER_HTTP_HOST, content: allFields, want: []int{1, 2}},
		{name: "short capture cannot select completed request", policy: "deny", remote: "localhost", kind: management.FilterType_FILTER_HTTP_HOST, content: allFields, parts: []tapHTTPTestPart{split[0], {payload: split[1].payload, shortRecord: true}}},
		{name: "remote URL and local conjunction", policy: "deny", remote: "/api/*", kind: management.FilterType_FILTER_HTTP_URL, content: allFields, want: []int{1, 2}},
		{name: "local cannot bypass remote miss", policy: "deny", remote: "elsewhere.test", kind: management.FilterType_FILTER_HTTP_HOST, content: allFields},
		{name: "remote IP and local match", policy: "deny", remote: "192.0.2.1", kind: management.FilterType_FILTER_IP_ADDRESS, content: allFields, want: []int{1, 2}},
		{name: "remote IP cannot bypass local miss", policy: "deny", remote: "192.0.2.1", kind: management.FilterType_FILTER_IP_ADDRESS, content: httpcapture.ContentFilterConfig{HostPatterns: []string{"elsewhere.test"}}},
		{name: "coalesced local owners all match", policy: "allow", content: httpcapture.ContentFilterConfig{HostPatterns: []string{"localhost"}}, parts: []tapHTTPTestPart{{payload: "GET /one HTTP/1.1\r\nHost: localhost\r\n\r\nGET /two HTTP/1.1\r\nHost: localhost\r\n\r\n"}}, want: []int{1}},
		{name: "coalesced local mixed owners refused", policy: "allow", content: httpcapture.ContentFilterConfig{HostPatterns: []string{"localhost"}}, parts: []tapHTTPTestPart{{payload: "GET /one HTTP/1.1\r\nHost: localhost\r\n\r\nGET /two HTTP/1.1\r\nHost: blocked.test\r\n\r\n"}}},
		{name: "coalesced remote mixed owners refused", policy: "deny", remote: "localhost", kind: management.FilterType_FILTER_HTTP_HOST, content: httpcapture.ContentFilterConfig{Methods: []string{"GET"}}, parts: []tapHTTPTestPart{{payload: "GET /one HTTP/1.1\r\nHost: localhost\r\n\r\nGET /two HTTP/1.1\r\nHost: blocked.test\r\n\r\n"}}},
		{name: "incomplete local owner cannot borrow IP", policy: "deny", remote: "192.0.2.1", kind: management.FilterType_FILTER_IP_ADDRESS, content: allFields, parts: split[:1]},
		{name: "withdraw captured prefix", policy: "deny", remote: "localhost", kind: management.FilterType_FILTER_HTTP_HOST, content: allFields, withdraw: true},
		{name: "remove readd cannot revive captured prefix", policy: "deny", remote: "localhost", kind: management.FilterType_FILTER_HTTP_HOST, content: allFields, withdraw: true, readd: true},
		{name: "forwarding quota refusal", policy: "allow", content: allFields, quota: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tapNativeTLSSettings(t, tc.policy)
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			parts, port := tc.parts, tc.port
			if parts == nil {
				parts = split
			}
			if port == 0 {
				port = 18080
			}
			originals, timestamps := tapNativeHTTPInput(t, input, port, parts)
			filterFile := filepath.Join(dir, "managed", "filters.yaml")
			require.NoError(t, os.Mkdir(filepath.Dir(filterFile), 0700))
			remote := &management.Filter{Id: "remote", Type: tc.kind, Pattern: tc.remote, Enabled: true}
			if tc.remote != "" {
				require.NoError(t, filtering.WriteFile(filterFile, map[string]*management.Filter{"remote": remote}))
			}
			config := processor.Config{ProcessorID: "native-http-tap", ListenAddr: "127.0.0.1:0", FilterFile: filterFile, WriteFile: output, GracefulShutdownTimeout: time.Second}
			runtime := tapHTTPTestRuntime(t, config, input, originals, tc.passes, tc.quota)
			effective := tapNativeHTTPConfig(port, tc.content)
			if tc.bodyLimit != 0 {
				effective.MaxBodySize = tc.bodyLimit
			}
			runtime.capturePass = tapHTTPProtocolPassFactory(runtime.localSource, runtime.appFilter, effective, runtime.sourceConfig.BufferSize)
			var native *httpcapture.HTTPPacketProcessor
			var transitionErr error
			if tc.withdraw || tc.quota {
				runtime.capturePass = tapHTTPObservedPass(runtime, effective, func(info capture.PacketInfo) {
					if tc.withdraw && info.SourceSequence == 1 {
						transitionErr = runtime.appFilter.UpdateFiltersChecked(nil)
						if tc.readd {
							transitionErr = errors.Join(transitionErr, runtime.appFilter.UpdateFiltersChecked([]*management.Filter{remote}))
						}
					}
				}, &native)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err := runtime.runWithContext(ctx, "native HTTP test", config)
			if tc.quota {
				require.Error(t, err)
				require.True(t, errors.Is(err, source.ErrFinitePayloadCoexistence) || errors.Is(err, payloadbudget.ErrTooLarge), "configured custody refusal must be reported: %v", err)
			} else {
				require.NoError(t, err)
			}
			require.NoError(t, ctx.Err(), "finite capture must finish without caller cancellation")
			require.NoError(t, transitionErr)
			if native != nil {
				stats := native.GetBufferStats()
				require.EqualValues(t, len(originals), stats.ProcessedPackets)
				if tc.quota {
					require.Zero(t, stats.ForwardedPackets)
					require.Positive(t, stats.LostPackets)
					require.Zero(t, runtime.localSource.Stats().PacketsForwarded)
					require.Equal(t, &stats.LostPackets, runtime.processor.SynthesizeVirtualHunter().Stats.NativeAnalysisLostOriginalRecords)
					require.Equal(t, stats.LostPackets, runtime.localSource.Stats().PacketsDropped, "native custody loss must not also count a source drop")
				}
				require.Zero(t, stats.RetainedBytes)
				require.Zero(t, stats.RetainedPackets)
				require.Zero(t, stats.ActiveSessions)
			}
			frames, times := tapNativeTLSOutput(t, output)
			var expected [][]byte
			var expectedTimes []time.Time
			passes := max(1, int(tc.passes))
			for pass := 0; pass < passes; pass++ {
				for _, index := range tc.want {
					expected, expectedTimes = append(expected, originals[index]), append(expectedTimes, timestamps[index])
				}
			}
			require.Equal(t, expected, frames, "output must preserve whole physical originals in capture order")
			require.Len(t, times, len(expectedTimes))
			for i, at := range expectedTimes {
				require.True(t, at.Equal(times[i]), "physical timestamp %d must survive", i)
			}
			require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Bytes)
			require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Allocations)
			require.False(t, runtime.localSource.IsStarted())
		})
	}
}

type tapHTTPEventSink struct {
	mu     sync.Mutex
	events []events.Event
}

func (s *tapHTTPEventSink) HandleEvent(_ context.Context, event events.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, event)
	return nil
}
func (*tapHTTPEventSink) Flush(context.Context) error { return nil }
func (*tapHTTPEventSink) Close(context.Context) error { return nil }

func TestTapNativeHTTPCanonicalCompletedEventsAndFiles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		capture bool
		limit   int
		want    int
	}{{"body disabled", false, 6, 0}, {"body preview short", true, 3, 0}, {"body preview complete", true, 6, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			tapNativeTLSSettings(t, "allow")
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			response := "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\nneedle"
			originals, timestamps := tapNativeHTTPInput(t, input, 443, []tapHTTPTestPart{{server: true, payload: response[:20]}, {server: true, payload: response[20:]}})
			effective := tapNativeHTTPConfig(443, httpcapture.ContentFilterConfig{StatusCodes: []string{"200"}, Keywords: []string{"needle"}, CaptureBody: tc.capture})
			effective.MaxBodySize = tc.limit
			analysis, err := effective.analysisConfig()
			require.NoError(t, err)
			config := processor.Config{ProcessorID: "native-http-events", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, HTTPAnalysis: analysis, EventQueueSize: 32, GracefulShutdownTimeout: time.Second}
			runtime := tapHTTPTestRuntime(t, config, input, originals, 0, false)
			runtime.capturePass = tapHTTPProtocolPassFactory(runtime.localSource, runtime.appFilter, effective, runtime.sourceConfig.BufferSize)
			sink := &tapHTTPEventSink{}
			require.NoError(t, runtime.processor.RegisterEventSink(sink, events.KindHTTP, events.KindFileMetadata))
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			require.NoError(t, runtime.runWithContext(ctx, "native HTTP events test", config))
			require.NoError(t, ctx.Err())
			counts := map[events.Kind]int{}
			sink.mu.Lock()
			for _, event := range sink.events {
				counts[event.Kind()]++
				require.True(t, events.HasValidDeliveryIdentity(event.Envelope()))
				require.Equal(t, "native-http-events-local", event.Envelope().Provenance.CaptureSource)
				if http, ok := event.(events.HTTPEvent); ok {
					require.EqualValues(t, 200, http.StatusCode)
					require.EqualValues(t, 6, http.ResponseBodyLength)
					require.True(t, timestamps[2].Equal(event.Envelope().Timestamp))
				}
				if file, ok := event.(events.FileMetadataEvent); ok {
					require.EqualValues(t, 6, file.SeenBytes)
				}
			}
			sink.mu.Unlock()
			require.Equal(t, tc.want, counts[events.KindHTTP], "one completed response must not become one event per original")
			require.Equal(t, tc.want, counts[events.KindFileMetadata], "files must share completed content selection")
			frames, _ := tapNativeTLSOutput(t, output)
			if tc.want != 0 {
				require.Equal(t, originals[1:], frames)
			} else {
				require.Empty(t, frames)
			}
			require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Bytes)
		})
	}
}

func TestTapNativeHTTPResponseControlAndTunnelFence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content httpcapture.ContentFilterConfig
		parts   []tapHTTPTestPart
		want    []int
	}{
		{name: "response status and associated request", content: httpcapture.ContentFilterConfig{HostPatterns: []string{"localhost"}, URLPatterns: []string{"/head"}, Methods: []string{"HEAD"}, StatusCodes: []string{"200"}}, parts: []tapHTTPTestPart{
			{payload: "HEAD /head HTTP/1.1\r\nHost: localhost\r\n\r\n"},
			{server: true, payload: "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n"},
		}, want: []int{2}},
		{name: "response status miss", content: httpcapture.ContentFilterConfig{StatusCodes: []string{"404"}}, parts: []tapHTTPTestPart{
			{payload: "HEAD /head HTTP/1.1\r\nHost: localhost\r\n\r\n"},
			{server: true, payload: "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n"},
		}},
		{name: "HEAD informational and following response", content: httpcapture.ContentFilterConfig{HostPatterns: []string{"localhost"}}, parts: []tapHTTPTestPart{
			{payload: "HEAD /head HTTP/1.1\r\nHost: localhost\r\n\r\nGET /next HTTP/1.1\r\nHost: localhost\r\n\r\n"},
			{server: true, payload: "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"},
		}, want: []int{1, 2}},
		{name: "CONNECT makes later bytes unavailable", content: httpcapture.ContentFilterConfig{Methods: []string{"CONNECT"}}, parts: []tapHTTPTestPart{
			{payload: "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost\r\n\r\n"},
			{server: true, payload: "HTTP/1.1 200 Connection Established\r\n\r\n"},
			{payload: "CONNECT localhost:443 HTTP/1.1\r\nHost: localhost\r\n\r\n"},
		}, want: []int{1, 2}},
		{name: "101 makes later bytes unavailable", content: httpcapture.ContentFilterConfig{HostPatterns: []string{"localhost"}}, parts: []tapHTTPTestPart{
			{payload: "GET /chat HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"},
			{server: true, payload: "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"},
			{payload: "GET /forged HTTP/1.1\r\nHost: localhost\r\n\r\n"},
		}, want: []int{1, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tapNativeTLSSettings(t, "allow")
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			originals, timestamps := tapNativeHTTPInput(t, input, 18080, tc.parts)
			config := processor.Config{ProcessorID: "native-http-control", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, GracefulShutdownTimeout: time.Second}
			runtime := tapHTTPTestRuntime(t, config, input, originals, 0, false)
			runtime.capturePass = tapHTTPProtocolPassFactory(runtime.localSource, runtime.appFilter, tapNativeHTTPConfig(18080, tc.content), runtime.sourceConfig.BufferSize)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			require.NoError(t, runtime.runWithContext(ctx, fmt.Sprintf("HTTP %s test", tc.name), config))
			require.NoError(t, ctx.Err())
			frames, times := tapNativeTLSOutput(t, output)
			require.Len(t, times, len(tc.want))
			var expected [][]byte
			for i, index := range tc.want {
				expected = append(expected, originals[index])
				require.True(t, timestamps[index].Equal(times[i]))
			}
			require.Equal(t, expected, frames)
			require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Bytes)
		})
	}
}
