//go:build all

package hunter

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	httpcapture "github.com/endorses/lippycat/internal/pkg/http"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func finiteHTTPClockOriginal(t *testing.T, server bool, seq uint32, payload string, at time.Time) capture.PacketInfo {
	t.Helper()
	info := httpIngressOriginal(t, seq, payload)
	if server {
		ip := info.Packet.NetworkLayer().(*layers.IPv4)
		tcp := info.Packet.TransportLayer().(*layers.TCP)
		ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
		tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		b := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, info.Packet.LinkLayer().(*layers.Ethernet), ip, tcp, gopacket.Payload(payload)))
		ci := info.Packet.Metadata().CaptureInfo
		info.Packet = gopacket.NewPacket(b.Bytes(), layers.LinkTypeEthernet, gopacket.Default)
		info.Packet.Metadata().CaptureInfo = ci
	}
	info.Packet.Metadata().Timestamp = at
	return info
}

func TestFiniteHunterHTTPAppliesExcludedTailBeforeNativeEOF(t *testing.T) {
	for _, tc := range []struct {
		name              string
		request, response string
		want              int
	}{
		{name: "waiting header", request: "GET /waiting HTTP/1.1\r\nHost: example.", want: 0},
		{name: "close-delimited response", request: "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n", response: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\npartial body", want: 1},
		{name: "complete fixed response", request: "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n", response: "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody", want: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			selected := &management.Filter{Id: "http-selected", Type: management.FilterType_FILTER_HTTP_HOST, Pattern: "example.test", Enabled: true}
			f := newFiniteHunterFixture(t, false, false, selected)
			require.NoError(t, f.hunter.Close())
			f.config.SupportedFilterTypes = protocolcatalog.MustLookup("http").SupportedFilterTypes
			f.config.NoFilterPolicy = "deny"
			f.config.BPFFilter = "tcp port 80"
			stream := httpcapture.DefaultHTTPStreamFactoryConfig()
			stream.MaxHeaderBytes = 1024
			framing, err := httpcapture.HunterFramingReservation(stream)
			require.NoError(t, err)
			f.config.HTTPPacketProcessorFactory = func(ctx context.Context, h *Hunter) (*httpcapture.HTTPPacketProcessor, error) {
				return httpcapture.NewHTTPPacketProcessor(ctx, h, httpcapture.NewContentFilter(httpcapture.ContentFilterConfig{HostPatterns: []string{"example.test"}}), httpcapture.HTTPHunterProcessorConfig{Stream: stream, FramingBytes: framing, Reassembly: pipeline.ReassemblyConfig{IdleTimeout: time.Minute}, Buffer: httpcapture.HunterBufferConfig{MaxBytes: 16 << 20, MaxPackets: 16, MaxSessions: 2, MaxContentBytes: 16 << 20, MaxBodySize: 65536}})
			}
			f.hunter, err = New(f.config)
			require.NoError(t, err)
			f.heartbeat.settled = f.hunter.finiteCaptureCompleted.Load
			at := time.Unix(1700000000, 123456789)
			originals := []capture.PacketInfo{finiteHTTPClockOriginal(t, false, 100, tc.request, at)}
			if tc.response != "" {
				originals = append(originals, finiteHTTPClockOriginal(t, true, 400, tc.response, at.Add(time.Second)))
			}
			high := at.Add(time.Hour)
			tail := offlineRawPacket(t, 1)
			tail.Packet.Metadata().Timestamp = high
			file, err := os.Create(f.config.OfflineFiles[0])
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(file)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			for _, info := range append(originals, tail) {
				require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
			}
			require.NoError(t, file.Close())
			ctx, _, done := runFiniteHunter(t, f.hunter)
			require.NoError(t, finiteHunterResult(t, done))
			require.NoError(t, ctx.Err())
			observed, known := f.hunter.captureManager.FinalObservationTime()
			require.True(t, known)
			require.True(t, high.Equal(observed))
			stats := f.hunter.ownedHTTPProcessor.GetBufferStats()
			require.EqualValues(t, len(originals), stats.ProcessedPackets, "BPF-excluded tail advances source time without becoming HTTP evidence")
			if tc.want < len(originals) {
				require.Positive(t, stats.DroppedPackets, "unfinished original must be retired")
			}
			require.Zero(t, stats.ActiveSessions)
			count := 0
			for _, pending := range finiteHunterCustody(t, f) {
				for _, packet := range pending.Batch.Packets {
					require.Less(t, count, tc.want, "idle expiry cannot manufacture HTTP response authority")
					original := originals[count]
					require.Equal(t, original.Packet.Data(), packet.Data)
					require.Equal(t, original.Packet.Metadata().Timestamp.UnixNano(), packet.TimestampNs)
					require.EqualValues(t, original.Packet.Metadata().Length, packet.OriginalLength)
					count++
				}
			}
			require.Equal(t, tc.want, count)
			require.Zero(t, f.hunter.ownedHTTPProcessor.GetBufferStats().RetainedBytes)
		})
	}
}
