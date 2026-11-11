//go:build processor || tap || all

package processor

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/clockdomain"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func replayDrainFile(t *testing.T, at, tail time.Time) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "excluded-tail.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriter(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	original := monitorModeDNSBatch(t).Envelopes[0].Data
	for i, ts := range []time.Time{at, tail} {
		raw := append([]byte(nil), original...)
		if i == 1 {
			raw[36], raw[37] = 0, 54
		}
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(raw), Length: len(raw)}, raw))
	}
	require.NoError(t, file.Close())
	return path
}

func TestFiniteReplayDrainFinalClockPreservesLiveConnections(t *testing.T) {
	p, err := newTestProcessor(t, Config{ProcessorID: "replay-drain", ListenAddr: "127.0.0.1:0", EventQueueSize: 32})
	require.NoError(t, err)
	sink := nativeTimeProcessor(t, p)
	at := time.Unix(100, 0)
	tail := at.Add(time.Hour)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{replayDrainFile(t, at, tail)}, BPFFilter: "udp and dst port 53", ProcessorID: p.config.ProcessorID, BatchSize: 1, BatchBuffer: 1, BufferSize: 4})
	p.SetPacketSource(local)
	// An active live flow shares the runtime with the finite local reader.
	liveAt := time.Unix(1700000000, 0)
	live := nativeTimeDNSBatch(t, liveAt, false, "live-peer")
	live.Envelopes[0].Source.Kind = pipeline.SourceLiveCapture
	live.Envelopes[0].Source.InputFile = ""
	live.Envelopes[0].Source.ObservationTimeKnown = false
	p.processBatch(live)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- local.Start(ctx) }()
	// Complete the reader first: its final high-water is now recorded while
	// the accepted packet remains queued and has not reached event analysis.
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("local reader did not join")
	}
	require.EqualValues(t, 1, p.eventRuntime.Stats().Observed)
	drained := make(chan struct{})
	go func() { p.consumeLocalSourceBatches(local); close(drained) }()
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("local accepted prefix did not drain")
	}
	final, known := local.FinalObservation()
	require.True(t, known)
	require.True(t, tail.Equal(final))
	require.EqualValues(t, 2, local.Stats().PacketsCaptured)
	require.EqualValues(t, 2, p.eventRuntime.Stats().Observed, "excluded tail ages analysis without an invented packet")
	// Refresh the existing live connection after replay EOF. If EOF incorrectly
	// closed its peer, final output would contain two single-packet live summaries.
	second := nativeTimeDNSBatch(t, liveAt.Add(time.Second), false, "live-peer")
	second.Envelopes[0].Source = live.Envelopes[0].Source
	second.Envelopes[0].Data[19]++ // distinct transmission; retained flow tuple is unchanged
	p.processBatch(second)
	p.eventRuntime.EOFDomain(clockdomain.Live)
	require.NoError(t, p.eventDispatcher.Close(context.Background()))
	sink.mu.Lock()
	defer sink.mu.Unlock()
	replay, liveSummaries := 0, 0
	for _, event := range sink.events {
		conn, ok := event.(events.ConnEvent)
		if !ok {
			continue
		}
		env := conn.Envelope()
		if env.NodeID == "live-peer" {
			liveSummaries++
			require.EqualValues(t, 2, conn.OriginPackets)
		} else if env.NodeID == p.config.ProcessorID {
			replay++
			require.True(t, at.Equal(env.Timestamp))
			require.Zero(t, conn.Duration)
		}
	}
	require.Equal(t, 1, replay)
	require.Equal(t, 1, liveSummaries)
}
