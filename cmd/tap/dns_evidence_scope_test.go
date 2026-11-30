//go:build tap || all

package tap

import (
	"context"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	dnscapture "github.com/endorses/lippycat/internal/pkg/dns"
	"github.com/endorses/lippycat/internal/pkg/eventconfig"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolcatalog"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestTapDNSCompletedLiveMessageCannotSeedEvidenceAfterReopen(t *testing.T) {
	af, err := hunter.NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(af.Close)
	s := source.NewLocalSource(source.DefaultLocalSourceConfig())
	t.Cleanup(s.Stop)
	owner, err := newTapDNSNativeOwner(t.Context(), s, af, tapDNSConfig{
		DetectTunneling: true, Domains: []string{"*.selected.test"},
		Native: dnscapture.PacketProcessorConfig{Ports: []uint16{15353}, MaxBytes: eventconfig.DefaultReassemblyRetainedBytes, MaxSessions: 100000, MaxAge: time.Minute},
	})
	require.NoError(t, err)
	message := tapNativeDNSFrame(t, "q83bc7v1zx294hj56nk0m4pt7res9w2ya.selected.test")
	frames, times := tapNativeDNSInput(t, filepath.Join(t.TempDir(), "query.pcap"), false, message[:3], message[3:])
	feed := func(index int, epoch string) {
		t.Helper()
		scope, err := observationscope.New(observationscope.Facts{NodeID: "tap", InterfaceName: "eth0", CaptureEpoch: epoch})
		require.NoError(t, err)
		pkt := gopacket.NewPacket(frames[index], layers.LinkTypeEthernet, gopacket.Default)
		pkt.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: times[index], Length: len(frames[index]), CaptureLength: len(frames[index])}
		capture.StampObservationScope(pkt, scope)
		owner.ProcessPacket(capture.PacketInfo{Packet: pkt, Interface: "eth0", LinkType: layers.LinkTypeEthernet, ObservationScope: scope})
	}
	feed(0, "old")
	feed(1, "old")
	owner.AdvanceCaptureBoundary(clockdomain.CaptureBoundary{Generation: 2, Epoch: "new", RequireEpoch: true, At: times[2].Add(time.Hour)})
	feed(2, "old")
	require.Empty(t, owner.analysis.GetSuspiciousDomains(0, 10))
	for i := range frames {
		feed(i, "new")
	}
	reports := owner.analysis.GetSuspiciousDomains(0, 10)
	require.Len(t, reports, 1)
	require.EqualValues(t, 1, reports[0].QueryCount)
}

func TestTapDNSCompletedEvidenceIsolatesInputFiles(t *testing.T) {
	for _, transport := range []string{"udp", "split", "coalesced"} {
		for _, separate := range []bool{false, true} {
			name := transport + "/same input"
			if separate {
				name = transport + "/separate inputs"
			}
			t.Run(name, func(t *testing.T) {
				tapNativeTLSSettings(t, "allow")
				dir := t.TempDir()
				inputA, inputB, output := filepath.Join(dir, "a.pcap"), filepath.Join(dir, "b.pcap"), filepath.Join(dir, "output.pcap")
				query := "q83bc7v1zx294hj56nk0m4pt7res9w2ya.selected.test"
				frame := tapNativeDNSFrame(t, query)
				var chunks [][]byte
				switch transport {
				case "udp":
					chunks = [][]byte{frame[2:]}
				case "split":
					chunks = [][]byte{frame[:3], frame[3:]}
				case "coalesced":
					chunks = [][]byte{append(append([]byte(nil), frame...), tapNativeDNSFrame(t, "q83bc7v1zx294hj56nk0m4pt7res9w2yb.selected.test")...)}
				}
				firstCount := 3
				paths := []string{inputA}
				if separate {
					firstCount = 2
					paths = append(paths, inputB)
				}
				var firstChunks [][]byte
				for i := 0; i < firstCount; i++ {
					firstChunks = append(firstChunks, chunks...)
				}
				frames, times := tapNativeDNSInput(t, inputA, transport == "udp", firstChunks...)
				if transport != "udp" {
					frames, times = frames[1:], times[1:]
				}
				if separate {
					otherFrames, otherTimes := tapNativeDNSInput(t, inputB, transport == "udp", chunks...)
					if transport != "udp" {
						otherFrames, otherTimes = otherFrames[1:], otherTimes[1:]
					}
					frames, times = append(frames, otherFrames...), append(times, otherTimes...)
				}
				config := processor.Config{ProcessorID: "dns-evidence-tap", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, GracefulShutdownTimeout: time.Second}
				passes := uint32(2)
				runtime, err := newTapRuntime(config, "", protocolcatalog.MustLookup("dns"), tapRuntimeHooks{ApplicationIPSelectors: true, ConfigureSourceConfig: func(c *source.LocalSourceConfig) {
					c.Interfaces, c.OfflineFiles, c.OfflinePasses = nil, paths, &passes
					c.Snaplen, c.BatchSize, c.BufferSize, c.BatchBuffer = 0, 100, 32, 2
					c.BatchTimeout = time.Hour
				}})
				require.NoError(t, err)
				effective := tapDNSConfig{Ports: []uint16{15353}, DetectTunneling: true, Domains: []string{"*.selected.test"}, Native: dnscapture.PacketProcessorConfig{Ports: []uint16{15353}, MaxBytes: eventconfig.DefaultReassemblyRetainedBytes, MaxSessions: 100000, MaxAge: 30 * time.Second}}
				var owners []*tapDNSNativeOwner
				runtime.capturePass = func(ctx context.Context) (tapCapturePass, error) {
					owner, err := newTapDNSNativeOwner(ctx, runtime.localSource, runtime.appFilter, effective)
					if err != nil {
						return tapCapturePass{}, err
					}
					owners = append(owners, owner)
					return tapCapturePass{Close: func() error { return owner.FinishCapture(context.Background()) }}, nil
				}
				t.Cleanup(runtime.appFilter.Close)
				t.Cleanup(func() { require.NoError(t, runtime.processor.Shutdown()) })
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				require.NoError(t, runtime.runWithContext(ctx, "DNS evidence source test", config))
				require.NoError(t, ctx.Err())
				require.Len(t, owners, int(passes), "each replay owns fresh bounded evidence")
				for _, owner := range owners {
					reports := owner.analysis.GetSuspiciousDomains(0, 10)
					counts := make([]int64, 0, len(reports))
					for _, report := range reports {
						require.Equal(t, "selected.test", report.Domain)
						require.Positive(t, report.Score)
						counts = append(counts, report.QueryCount)
					}
					sort.Slice(counts, func(i, j int) bool { return counts[i] < counts[j] })
					factor := int64(1)
					if transport == "coalesced" {
						factor = 2
					}
					if separate {
						require.Equal(t, []int64{factor, 2 * factor}, counts)
					} else {
						require.Equal(t, []int64{3 * factor}, counts)
					}
					require.Zero(t, owner.Stats().RetainedBytes)
				}
				gotFrames, gotTimes := tapNativeTLSOutput(t, output)
				want, got := make(map[string]int), make(map[string]int)
				for i, frame := range frames {
					want[string(frame)+times[i].UTC().Format(time.RFC3339Nano)] += int(passes)
				}
				for i, frame := range gotFrames {
					got[string(frame)+gotTimes[i].UTC().Format(time.RFC3339Nano)]++
				}
				require.Equal(t, want, got, "all selected physical originals and timestamps remain unchanged across replay")
				require.Zero(t, runtime.localSource.ForwardingPayloadSnapshot().Bytes)
			})
		}
	}
}
