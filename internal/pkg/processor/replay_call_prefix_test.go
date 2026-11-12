//go:build processor || tap || all

package processor

import (
	"io"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestReplayCallWriterReceivesAcceptedPrefixBeforeFutureExpiry(t *testing.T) {
	cfg := DefaultPcapWriterConfig()
	cfg.Enabled, cfg.OutputDir = true, t.TempDir()
	p, err := newTestProcessor(t, Config{ListenAddr: ":0", ProcessorID: "replay-prefix", PcapWriterConfig: cfg, CallCompletionMonitorConfig: &CallCompletionMonitorConfig{RetryWindow: time.Minute}})
	require.NoError(t, err)
	var closed atomic.Int32
	var filename string
	p.sessionOutputManager.writer.config.OnFileClose = func(path string) { filename = path; closed.Add(1) }
	passes := uint32(2)
	local := source.NewLocalSource(source.LocalSourceConfig{OfflineFiles: []string{"unused"}, OfflinePasses: &passes})
	p.SetPacketSource(local)
	at := time.Unix(100, 0)
	invite := clockCallPacket("call", "INVITE", "INVITE", 0, at)
	failure := clockCallPacket("call", "RESPONSE", "INVITE", 503, at.Add(time.Second))
	media := clockCallPacket("call", "", "", 0, at.Add(2*time.Minute))
	media.Metadata.Rtp = &data.RTPMetadata{Ssrc: 1, Sequence: 1}
	for i, packet := range []*data.CapturedPacket{invite, failure, media} {
		packet.Data = []byte{byte(i + 1), 2, 3, 4}
		packet.LinkType = uint32(layers.LinkTypeEthernet)
		packet.CaptureLength, packet.OriginalLength = 4, 4
	}
	packets := []*data.CapturedPacket{invite, failure, {TimestampNs: at.Add(2 * time.Minute).UnixNano(), Metadata: &data.PacketMetadata{Transport: "udp"}}, media}
	batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: local.SourceID(), CaptureEpoch: "prefix", Packets: packets})
	require.NoError(t, err)
	batch.HistoricalReplay = true
	for i, observed := range []time.Time{at, at.Add(time.Second), at.Add(2 * time.Minute), at.Add(2 * time.Minute)} {
		batch.Envelopes[i].Source.ObservationTime, batch.Envelopes[i].Source.ObservationTimeKnown = observed, true
	}
	p.processBatch(batch)
	require.True(t, p.callLifecycle.IsFinalized(scopedCallKey("replay/prefix", "call")))
	require.EqualValues(t, 1, closed.Load(), "future progress closes the single accepted SIP writer")
	f, err := os.Open(filename)
	require.NoError(t, err)
	defer f.Close()
	reader, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	for _, expected := range []*data.CapturedPacket{invite, failure} {
		raw, ci, err := reader.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, expected.Data, raw)
		require.True(t, time.Unix(0, expected.TimestampNs).Equal(ci.Timestamp))
	}
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF, "expired future media must neither reopen output nor duplicate earlier packets")
	require.NoError(t, p.sessionOutputManager.FinishCaptureScope("replay/prefix"))
	require.EqualValues(t, 1, closed.Load())
}
