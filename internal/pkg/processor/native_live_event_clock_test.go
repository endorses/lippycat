//go:build processor || tap || all

package processor

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/detector/observationclock"
	"github.com/endorses/lippycat/internal/pkg/eventanalysis"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/pkg/protocolmeta"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestNativeTapLiveEventTCPUsesInstalledSourceClock(t *testing.T) {
	const idle = eventanalysis.DefaultConnectionIdleTimeout
	for _, tc := range []struct {
		name  string
		eager bool
		age   time.Duration
		want  int
	}{
		{"eager runtime before deadline", true, idle - time.Nanosecond, 1},
		{"eager runtime at deadline", true, idle, 0},
		{"deferred runtime at deadline", false, idle, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{ProcessorID: "clock-tap", ListenAddr: "127.0.0.1:0", EventQueueSize: 128}
			if tc.eager {
				cfg.LogConfig = &StructuredLogConfig{Enabled: true, Directory: t.TempDir(), Format: "json", Streams: []string{"smtp"}}
			}
			p, err := newTestProcessor(t, cfg)
			require.NoError(t, err)
			initial := p.eventRuntime
			require.Equal(t, tc.eager, initial != nil)
			reader, writeEnd, err := os.Pipe()
			require.NoError(t, err)
			closeWriter := sync.OnceValue(writeEnd.Close)
			t.Cleanup(func() {
				require.NoError(t, closeWriter())
				if err := reader.Close(); err != nil && !errors.Is(err, syscall.EBADF) && !errors.Is(err, os.ErrClosed) {
					t.Errorf("close capture reader: %v", err)
				}
			})
			writer := pcapgo.NewWriterNanos(writeEnd)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: cfg.ProcessorID, BufferSize: 32, BatchSize: 1, BatchBuffer: 32,
				CaptureInterfaces: func() []pcaptypes.PcapInterface {
					return []pcaptypes.PcapInterface{&liveOutputScopeInterface{name: "smtp-capture", reader: reader}}
				},
			})
			base := time.Unix(1000, 0)
			var elapsed atomic.Int64
			clock := observationclock.NewLive(func() time.Time { return base.Add(time.Duration(elapsed.Load())) })
			p.SetPacketSource(local)
			if !tc.eager {
				require.NoError(t, local.SetObservationClock(clock))
			}
			sink := &collectingSink{}
			require.NoError(t, p.RegisterEventSink(sink, events.KindSMTP, events.KindConn))
			if tc.eager {
				require.Same(t, initial, p.eventRuntime)
				// Source configuration remains legal up to Start.
				require.NoError(t, local.SetObservationClock(clock))
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- p.Start(ctx) }()
			t.Cleanup(func() {
				cancel()
				require.NoError(t, closeWriter())
				select {
				case err := <-done:
					require.NoError(t, err)
				case <-time.After(5 * time.Second):
					t.Error("live event source did not join")
				}
			})
			at := time.Unix(1700000000, 0)
			packets, err := eventfixture.SMTPExchange("354 continue\r\n", at)
			require.NoError(t, err)
			future, err := eventfixture.SMTPExchangeOnPorts("", at.Add(24*time.Hour), 41000, 25, "progress", "")
			require.NoError(t, err)
			write := func(info capture.PacketInfo) {
				require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
			}
			for _, info := range packets[:7] {
				write(info)
			}
			write(future[0])
			require.Eventually(t, func() bool { return p.eventAnalysisStats().Observed == 8 }, 5*time.Second, time.Millisecond)

			connections := func(nodeID string) []events.ConnEvent {
				require.NoError(t, p.eventDispatcher.Flush(t.Context()))
				sink.mu.Lock()
				defer sink.mu.Unlock()
				var out []events.ConnEvent
				for _, event := range sink.events {
					if conn, ok := event.(events.ConnEvent); ok && conn.Envelope().NodeID == nodeID && conn.Envelope().Flow.SourcePort == 40000 {
						out = append(out, conn)
					}
				}
				return out
			}
			checkSummary := func(summary events.ConnEvent, first, last int) {
				t.Helper()
				start, end := packets[first].Packet.Metadata().Timestamp, packets[last].Packet.Metadata().Timestamp
				require.True(t, start.Equal(summary.Envelope().Timestamp))
				require.Equal(t, end.Sub(start), summary.Duration)
				require.EqualValues(t, last-first+1, summary.OriginPackets+summary.ResponsePackets)
				require.NotEmpty(t, summary.Envelope().UID)
			}
			require.Empty(t, connections(cfg.ProcessorID), "the local hardware jump cannot publish an early summary")

			// Identical remote packet bytes still age on their sending capture timeline.
			remote := func(info capture.PacketInfo) {
				ci := info.Packet.Metadata().CaptureInfo
				p.emitProtocolEvents("remote", []*data.CapturedPacket{{Data: info.Packet.Data(), TimestampNs: ci.Timestamp.UnixNano(),
					LinkType: uint32(info.LinkType), CaptureLength: uint32(ci.CaptureLength), OriginalLength: uint32(ci.Length),
					InterfaceName: info.Interface, Metadata: protocolmeta.Enrich(info.Packet, nil, false)}})
			}
			for _, info := range packets[:7] {
				remote(info)
			}
			require.Empty(t, connections("remote"), "the local hardware jump cannot advance transported TCP either")
			remote(future[0])
			retired := connections("remote")
			require.Len(t, retired, 1)
			checkSummary(retired[0], 0, 6)
			require.Empty(t, connections(cfg.ProcessorID))
			remote(packets[7])
			elapsed.Store(int64(tc.age))
			write(packets[7])
			require.Eventually(t, func() bool { return p.eventAnalysisStats().Observed == 18 }, 5*time.Second, time.Millisecond)
			// Move the installed source clock past the final local observation.
			// This real capture record retires the remaining local summaries.
			elapsed.Store(int64(tc.age + idle))
			write(future[0])
			require.Eventually(t, func() bool { return p.eventAnalysisStats().Observed == 19 }, 5*time.Second, time.Millisecond)
			remoteSummaries := connections("remote")
			require.Len(t, remoteSummaries, 2)
			checkSummary(remoteSummaries[1], 7, 7)
			require.NotEqual(t, retired[0].Envelope().UID, remoteSummaries[1].Envelope().UID)
			localSummaries := connections(cfg.ProcessorID)
			if tc.want == 1 {
				require.Len(t, localSummaries, 1)
				checkSummary(localSummaries[0], 0, 7)
				require.Equal(t, "SMTP", localSummaries[0].Service)
			} else {
				require.Len(t, localSummaries, 2)
				checkSummary(localSummaries[0], 0, 6)
				checkSummary(localSummaries[1], 7, 7)
				require.NotEqual(t, localSummaries[0].Envelope().UID, localSummaries[1].Envelope().UID)
			}
			require.NotEqual(t, localSummaries[0].Envelope().UID, retired[0].Envelope().UID)
			require.Equal(t, localSummaries[0].Envelope().CommunityID, retired[0].Envelope().CommunityID)
			sink.mu.Lock()
			defer sink.mu.Unlock()
			var count int
			for _, event := range sink.events {
				if m, ok := event.(events.SMTPEvent); ok && m.Subject != "" {
					count++
					require.Equal(t, cfg.ProcessorID, m.Envelope().NodeID)
					require.Equal(t, localSummaries[0].Envelope().UID, m.Envelope().UID)
					require.Equal(t, "captured approval", m.Subject)
					require.True(t, packets[7].Packet.Metadata().Timestamp.Equal(m.Envelope().Timestamp))
				}
			}
			require.Equal(t, tc.want, count)
		})
	}
}
