//go:build all

package hunter

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/endorses/lippycat/internal/pkg/hunter/connection"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type bestEffortEOFOutput struct {
	flushes chan chan struct{}
	closed  chan struct{}
}

func (bestEffortEOFOutput) HandleEvent(context.Context, events.Event) error { return nil }
func (bestEffortEOFOutput) Close(context.Context) error                     { return nil }

func (output bestEffortEOFOutput) Flush(ctx context.Context) error {
	continueFlush := make(chan struct{})
	select {
	case output.flushes <- continueFlush:
	case <-output.closed:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-continueFlush:
		return nil
	case <-output.closed:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestBestEffortFiniteHunterStartRepeatedFileReplayToMTLSProcessor(t *testing.T) {
	_, certificate, key, _ := rawIntegrationCertificate(t)
	dir := t.TempDir()
	inputs := []string{filepath.Join(dir, "first.pcap"), filepath.Join(dir, "second.pcap")}
	output := filepath.Join(dir, "processor.pcap")
	records := []capture.PacketInfo{offlineRawPacket(t, 1), offlineRawPacket(t, 2), offlineRawPacket(t, 3)}
	physical := []time.Time{time.Unix(70, 33), time.Unix(60, 12), time.Unix(50, 5)}
	for i, record := range records {
		ci := &record.Packet.Metadata().CaptureInfo
		ci.Timestamp = physical[i]
		ci.Length += i + 1
	}
	for i, selection := range [][]capture.PacketInfo{records[:2], records[2:]} {
		file, err := os.Create(inputs[i])
		require.NoError(t, err)
		writer := pcapgo.NewWriterNanos(file)
		require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
		for _, record := range selection {
			require.NoError(t, writer.WritePacket(record.Packet.Metadata().CaptureInfo, record.Packet.Data()))
		}
		require.NoError(t, file.Close())
	}

	receiver, err := processor.New(processor.Config{
		ProcessorID: "receiver", ListenAddr: "127.0.0.1:0", WriteFile: output,
		FilterFile: filepath.Join(dir, "filters", "filters.yaml"),
		TLSEnabled: true, TLSClientAuth: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key,
	})
	require.NoError(t, err)
	gate := bestEffortEOFOutput{flushes: make(chan chan struct{}), closed: make(chan struct{})}
	require.NoError(t, receiver.RegisterEventSink(gate, events.KindConn))
	receiverCtx, stopReceiver := context.WithCancel(t.Context())
	receiverDone := make(chan error, 1)
	go func() { receiverDone <- receiver.Start(receiverCtx); close(receiverDone) }()
	t.Cleanup(func() {
		close(gate.closed)
		stopReceiver()
		select {
		case err := <-receiverDone:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Error("processor did not join")
		}
	})
	require.Eventually(t, func() bool { return receiver.ListenAddr() != "" }, 3*time.Second, time.Millisecond)

	passes := uint32(3)
	config := Config{
		HunterID: "edge", ProcessorAddr: receiver.ListenAddr(), OfflineFiles: inputs, OfflinePasses: &passes,
		TLSEnabled: true, TLSCAFile: certificate, TLSCertFile: certificate, TLSKeyFile: key, NoFilterPolicy: "allow",
		BatchSize: 2, BatchTimeout: time.Hour, BatchQueueSize: 1, BufferSize: 2, SendTimeout: 5 * time.Second,
		Failover: failover.Config{AttemptTimeout: time.Second, ReconnectAttempts: 1},
	}
	h, err := New(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	ctx, _, done := runFiniteHunter(t, h)

	var registrationEpoch string
	sessions := make(map[string]bool, passes)
	transportEpochs := make(map[string]bool, passes)
	for pass := uint32(1); pass <= passes; pass++ {
		var release chan struct{}
		select {
		case release = <-gate.flushes:
		case err := <-done:
			t.Fatalf("hunter exited before processor could settle pass %d: %v", pass, err)
		case <-time.After(5 * time.Second):
			t.Fatalf("processor did not reach EOF output for pass %d", pass)
		}
		expected := uint64(pass) * uint64(len(records))
		require.Equal(t, expected, receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
		topology, err := receiver.GetTopology(ctx, &management.TopologyRequest{})
		require.NoError(t, err)
		reports := topology.GetProcessor().GetPacketBatchReports().GetReports()
		require.Len(t, reports, 1)
		report := reports[0]
		require.Equal(t, config.HunterID, report.GetSourceId())
		require.Equal(t, management.PacketBatchReplay_PACKET_BATCH_REPLAY_HISTORICAL, report.GetReplay())
		require.EqualValues(t, 2, report.GetBatchSequence(), "each pass seals its partial final batch")
		require.NotEmpty(t, report.GetOwnerEpoch())
		if pass == 1 {
			registrationEpoch = report.GetOwnerEpoch()
		}
		require.Equal(t, registrationEpoch, report.GetOwnerEpoch())
		require.NotEmpty(t, report.GetProducerSessionId())
		require.NotEmpty(t, report.GetCaptureEpoch())
		require.False(t, sessions[report.GetProducerSessionId()])
		require.False(t, transportEpochs[report.GetCaptureEpoch()])
		sessions[report.GetProducerSessionId()] = true
		transportEpochs[report.GetCaptureEpoch()] = true
		select {
		case err := <-done:
			t.Fatalf("hunter exited before processor finished pass %d: %v", pass, err)
		case <-gate.flushes:
			t.Fatalf("processor began another EOF before finishing pass %d", pass)
		case <-time.After(20 * time.Millisecond):
		}
		require.Equal(t, expected, h.GetStatsCollector().GetCaptured())
		close(release)
	}
	require.NoError(t, finiteHunterResult(t, done))
	require.NoError(t, ctx.Err(), "finite replay must complete without caller cancellation")
	require.EqualValues(t, int(passes)*len(records), h.GetStatsCollector().GetForwarded())
	require.Zero(t, h.GetStatsCollector().GetDropped())
	require.Zero(t, h.ForwardingPayloadSnapshot().Bytes)

	// The processor is still running. Successful Hunter.Start includes the
	// processor's output flush at each joined EOF, including the last pass.
	file, err := os.Open(output)
	require.NoError(t, err)
	defer func() { require.NoError(t, file.Close()) }()
	reader, err := pcapgo.NewReader(file)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, reader.LinkType())
	for range passes {
		for _, record := range records {
			data, ci, err := reader.ReadPacketData()
			require.NoError(t, err)
			require.Equal(t, record.Packet.Data(), data)
			expected := record.Packet.Metadata().CaptureInfo
			require.True(t, expected.Timestamp.Equal(ci.Timestamp))
			require.Equal(t, expected.CaptureLength, ci.CaptureLength)
			require.Equal(t, expected.Length, ci.Length)
		}
	}
	_, _, err = reader.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)

	config.HunterID = "edge-outside-certificate"
	config.ShutdownDrainTimeout = 100 * time.Millisecond
	refused, err := New(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, refused.Close()) })
	_, stopRefused, denied := runFiniteHunter(t, refused)
	require.Eventually(t, func() bool {
		status := refused.finalControl.Load()
		if status == nil {
			return false
		}
		manager, ok := status.control.(*connection.Manager)
		return ok && strings.Contains(manager.Status().Reason, "best-effort replay source must match verified client certificate")
	}, 5*time.Second, time.Millisecond)
	require.Zero(t, refused.GetStatsCollector().GetCaptured())
	stopRefused()
	require.ErrorIs(t, finiteHunterResult(t, denied), context.Canceled)
	require.Zero(t, refused.GetStatsCollector().GetCaptured())
	require.EqualValues(t, int(passes)*len(records), receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
}
