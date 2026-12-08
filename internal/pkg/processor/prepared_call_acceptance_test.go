//go:build processor || tap || all

package processor

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/mediaadmission"
	"github.com/endorses/lippycat/internal/pkg/packetdedup"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func preparedAcceptanceProcessor(t *testing.T) (*Processor, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "calls")
	p, err := newTestProcessor(t, Config{ProcessorID: "prepared-acceptance", ListenAddr: "127.0.0.1:0", PacketDedup: packetdedup.Settings{Enabled: true, Window: time.Minute}, MediaRules: MediaRulesConfig{Sources: []MediaSourceMapping{{HunterID: "remote", Interface: "private-segment", Domain: mediaadmission.DomainID(1)}}}, PcapWriterConfig: &PcapWriterConfig{Enabled: true, OutputDir: dir, FilePattern: "{callid}.pcap", BufferSize: 4096, SyncInterval: time.Hour}})
	require.NoError(t, err)
	return p, dir
}

func TestPreparedCallWriteRefusalReturnsErrorAndCanRetry(t *testing.T) {
	p, dir := preparedAcceptanceProcessor(t)
	at := time.Unix(100, 7)
	dedupConfig := p.config.PacketDedup.Config()
	dedupConfig.Clock = func() time.Time { return at }
	detector, err := packetdedup.New(dedupConfig)
	require.NoError(t, err)
	p.packetDuplicates = detector
	packet := withOfflineLICapture(t, protocolHandoverSIP(t, at, "INVITE"), at, at, false, false)
	packet.Data[18], packet.Data[19] = 0, 42
	batch := preparedEventBatch(t, packet)
	capture, err := p.beginPreparedCallCapture(batch)
	require.NoError(t, err)
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.WriteFile(dir, []byte("not a directory"), 0o600))
	err = capture.ProcessBatch(batch)
	require.ErrorContains(t, err, "write prepared call packet")
	require.Empty(t, batch.CallAnalysisOwner)
	require.Zero(t, capture.inflight, "failed output releases synchronous capture admission")
	failed := p.packetDuplicates.Stats()
	require.EqualValues(t, 1, failed.Aborts, "refused writer claim remains retryable")
	require.Positive(t, failed.Commits, "other independently accepted consumers retain their receipts")
	require.Zero(t, failed.InFlight)
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.Mkdir(dir, 0o700))
	retry := preparedEventBatch(t, packet)
	require.NoError(t, capture.ProcessBatch(retry))
	require.Greater(t, p.packetDuplicates.Stats().Commits, failed.Commits)
	require.NoError(t, capture.Finish(context.Background()))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	file, err := os.Open(filepath.Join(dir, entries[0].Name()))
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	raw, ci, err := reader.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, packet.Data, raw)
	require.True(t, ci.Timestamp.Equal(at))
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF, "retry writes exactly the previously refused packet")
}

func TestPreparedCallAnalysisOwnerRefusalReturnsError(t *testing.T) {
	p, dir := preparedAcceptanceProcessor(t)
	at := time.Unix(100, 0)
	packet := withOfflineLICapture(t, protocolHandoverSIP(t, at, "INVITE"), at, at, false, false)
	batch := preparedEventBatch(t, packet)
	capture, err := p.beginPreparedCallCapture(batch)
	require.NoError(t, err)
	child, err := fileCallScope(capture.scope, batch.Envelopes[0].Source.ObservationScope)
	require.NoError(t, err)
	require.True(t, p.callAggregator.BeginCaptureAnalysis("foreign"))
	p.callAggregator.AdvanceCaptureAnalysis("foreign", at)
	require.True(t, p.callAggregator.ProcessPacketAnalysis(scopedCallPacket(packet, child), "remote", child, "foreign"))
	err = capture.ProcessBatch(batch)
	require.ErrorContains(t, err, "analysis rejected")
	require.Empty(t, batch.CallAnalysisOwner)
	require.Zero(t, capture.inflight)
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries, "rejected analysis cannot be reported as accepted per-call output")
}

func TestLegacyCallWriteRefusalRetainsExpectedNoOpBehavior(t *testing.T) {
	p, dir := preparedAcceptanceProcessor(t)
	require.NoError(t, os.Remove(dir))
	require.NoError(t, os.WriteFile(dir, []byte("not a directory"), 0o600))
	packet := protocolHandoverSIP(t, time.Unix(100, 0), "INVITE")
	batch, err := source.FromProtoBatchE(&data.PacketBatch{HunterId: "remote", Packets: []*data.CapturedPacket{packet}})
	require.NoError(t, err)
	require.NoError(t, p.processBatchChecked(batch))
}

func TestPreparedCallCorrelationOwnerRefusalReturnsError(t *testing.T) {
	p, _ := preparedAcceptanceProcessor(t)
	at := time.Unix(100, 0)
	packet := withOfflineLICapture(t, protocolHandoverSIP(t, at, "RESPONSE"), at, at, false, false)
	batch := preparedEventBatch(t, packet)
	capture, err := p.beginPreparedCallCapture(batch)
	require.NoError(t, err)
	child, err := fileCallScope(capture.scope, batch.Envelopes[0].Source.ObservationScope)
	require.NoError(t, err)
	p.callCorrelator.AdvanceCaptureAnalysis("foreign", at)
	require.True(t, p.callCorrelator.processPacketAnalysis(scopedCallPacket(packet, child), "remote", child, "foreign"))
	err = capture.ProcessBatch(batch)
	require.ErrorContains(t, err, "correlation rejected")
	require.Empty(t, batch.CallAnalysisOwner)
	require.Zero(t, capture.inflight)
}
