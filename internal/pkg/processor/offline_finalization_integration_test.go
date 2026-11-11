//go:build processor || tap || all

package processor

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type finiteEventInputGate struct {
	count                      int
	entered, release, finished chan struct{}
}

func (g *finiteEventInputGate) AssemblePacket(capture.PacketInfo) bool {
	g.count++
	if g.count == 8 {
		close(g.entered)
		<-g.release
	}
	return false
}
func (g *finiteEventInputGate) FinishCapture(context.Context) error { close(g.finished); return nil }

// Exercise the same Processor.Start + finite LocalSource composition as tap.
// No manual Runtime.EOF or dispatcher drain substitutes for lifecycle cleanup.
func TestFiniteTapEventFinalizationPreservesSourceCauseAndCapturedTime(t *testing.T) {
	for _, ending := range []string{"complete EOF", "incomplete EOF", "corrupt", "changed", "cancel"} {
		t.Run(ending, func(t *testing.T) {
			at := time.Unix(100, 123)
			originals, err := eventfixture.SMTPExchange("354 continue\r\n", at)
			require.NoError(t, err)
			complete := ending == "complete EOF"
			if !complete {
				originals = originals[:7]
			} // complete MIME body, but no SMTP DATA terminator or FIN
			path := filepath.Join(t.TempDir(), "mail.pcap")
			file, err := os.Create(path)
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(file)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			for _, info := range originals {
				require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
			}
			gated := ending == "changed" || ending == "cancel"
			if gated {
				for i := 0; i < 64; i++ {
					info := originals[len(originals)-1]
					require.NoError(t, writer.WritePacket(info.Packet.Metadata().CaptureInfo, info.Packet.Data()))
				}
			}
			if ending == "corrupt" {
				for _, value := range []uint32{100000, 0, 64, 64} {
					require.NoError(t, binary.Write(file, binary.LittleEndian, value))
				}
				_, err = file.Write([]byte{1, 2})
				require.NoError(t, err)
			}
			require.NoError(t, file.Close())
			p, err := newTestProcessor(t, Config{ProcessorID: "finite-events", ListenAddr: "127.0.0.1:0", EventQueueSize: 128, LogConfig: &StructuredLogConfig{IncludeEmailBodyPreview: true}})
			require.NoError(t, err)
			sink := &collectingSink{}
			require.NoError(t, p.RegisterEventSink(sink, events.KindSMTP, events.KindFileMetadata, events.KindConn))
			local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{path}, ProcessorID: "finite-events", BatchSize: 1, BatchBuffer: 1, BufferSize: 1})
			var gate *finiteEventInputGate
			var unblock sync.Once
			if gated {
				gate = &finiteEventInputGate{entered: make(chan struct{}), release: make(chan struct{}), finished: make(chan struct{})}
				local.SetTCPAssembler(gate)
				t.Cleanup(func() { unblock.Do(func() { close(gate.release) }) })
			}
			p.SetPacketSource(local)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- p.Start(ctx) }()
			if gated {
				select {
				case <-gate.entered:
				case <-time.After(5 * time.Second):
					t.Fatal("finite source did not reach post-DATA barrier")
				}
				require.Eventually(t, func() bool { return p.eventAnalysisStats().Observed >= 7 }, 5*time.Second, time.Millisecond, "incomplete DATA must reach actual event parser before termination")
				if ending == "changed" {
					require.NoError(t, os.Truncate(path, 24))
				} else {
					cancel()
				}
				unblock.Do(func() { close(gate.release) })
			}
			select {
			case err = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("finite processor did not join source and event finalization")
			}
			switch ending {
			case "corrupt":
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
				require.NotErrorIs(t, err, context.Canceled)
			case "changed":
				require.ErrorIs(t, err, offline.ErrSourceChanged)
				require.NotErrorIs(t, err, context.Canceled)
			case "cancel":
				require.ErrorIs(t, err, context.Canceled)
			default:
				require.NoError(t, err)
			}
			if ending != "cancel" {
				require.NoError(t, ctx.Err())
			}
			high, known := local.FinalObservation()
			require.True(t, known)
			last := originals[len(originals)-1].Packet.Metadata().Timestamp
			require.True(t, high.Equal(last), "failed record headers and wall time cannot supply final observation: %v", high)
			require.GreaterOrEqual(t, p.eventAnalysisStats().Observed, uint64(7))
			require.Zero(t, p.eventAnalysisStats().ReassemblyRetention.Used, "joined event lifecycle releases incomplete parser ownership")
			sink.mu.Lock()
			defer sink.mu.Unlock()
			messages, files, connections := 0, 0, 0
			for _, event := range sink.events {
				require.False(t, event.Envelope().Timestamp.After(last), "finalization cannot invent a future event timestamp")
				switch e := event.(type) {
				case events.SMTPEvent:
					if e.Subject != "" {
						messages++
						require.Equal(t, "captured approval", e.Subject)
					}
				case events.FileMetadataEvent:
					files++
				case events.ConnEvent:
					connections++
					require.LessOrEqual(t, e.Duration, last.Sub(at))
				}
			}
			require.Positive(t, connections, "real captured TCP input must produce final lifecycle output")
			if complete {
				require.Positive(t, messages)
				require.Positive(t, files)
			} else {
				require.Zero(t, messages, "incomplete DATA has no completed-message authority")
				require.Zero(t, files, "a complete MIME body alone cannot finalize incomplete SMTP DATA")
			}
			if gated {
				select {
				case <-gate.finished:
				default:
					t.Fatal("source finisher was not joined")
				}
			}
		})
	}
}
