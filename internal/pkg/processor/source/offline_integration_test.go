package source

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func finiteLocalFrame(t *testing.T, marker byte) []byte {
	t.Helper()
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true},
		&layers.Ethernet{SrcMAC: []byte{0, 0, 0, 0, 0, 1}, DstMAC: []byte{0, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4},
		&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}},
		&layers.UDP{SrcPort: 40000, DstPort: 55000}, gopacket.Payload([]byte{marker})))
	return append([]byte(nil), buffer.Bytes()...)
}
func finiteLocalFile(t *testing.T, ng bool, times ...time.Time) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "finite.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	var write func(gopacket.CaptureInfo, []byte) error
	var flush func() error
	if ng {
		writer, err := pcapgo.NewNgWriter(file, layers.LinkTypeEthernet)
		require.NoError(t, err)
		write = writer.WritePacket
		flush = writer.Flush
	} else {
		writer := pcapgo.NewWriterNanos(file)
		require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
		write = writer.WritePacket
	}
	for i, at := range times {
		frame := finiteLocalFrame(t, byte(i))
		require.NoError(t, write(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	if flush != nil {
		require.NoError(t, flush())
	}
	require.NoError(t, file.Close())
	return path
}
func finiteLocalStart(t *testing.T, s *LocalSource) (context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	t.Cleanup(cancel)
	return cancel, done
}
func finiteLocalCollect(t *testing.T, s *LocalSource) []*PacketBatch {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var batches []*PacketBatch
	for {
		select {
		case batch, open := <-s.Batches():
			if !open {
				return batches
			}
			require.NotNil(t, batch)
			batches = append(batches, batch)
			batch.RunAfterProcess()
		case <-ctx.Done():
			t.Fatal("finite local batching did not close")
			return nil
		}
	}
}
func finiteLocalResult(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("finite local source did not join")
		return context.DeadlineExceeded
	}
}
func finiteLocalMarkers(t *testing.T, batches []*PacketBatch) []byte {
	t.Helper()
	var markers []byte
	for _, batch := range batches {
		for _, env := range batch.Envelopes {
			packet := gopacket.NewPacket(env.Data, layers.LayerTypeEthernet, gopacket.Default)
			udp, ok := packet.TransportLayer().(*layers.UDP)
			require.True(t, ok)
			require.Len(t, udp.Payload, 1)
			markers = append(markers, udp.Payload[0])
		}
	}
	return markers
}
func TestFiniteLocalSourceFinalPartialBatchAndExactLocalTimes(t *testing.T) {
	times := []time.Time{time.Unix(0, 0).UTC(), time.Unix(1<<34, 123).UTC(), time.Unix(10, 456).UTC()}
	path := finiteLocalFile(t, true, times...)
	files := []string{path}
	source := NewLocalSource(LocalSourceConfig{OfflineFiles: files, BatchSize: 100, BatchTimeout: time.Hour, BufferSize: 8, BatchBuffer: 1, ProcessorID: "finite"})
	files[0] = "/missing/caller-mutated.pcap"
	_, done := finiteLocalStart(t, source)
	batches := finiteLocalCollect(t, source)
	require.NoError(t, finiteLocalResult(t, done))
	require.Len(t, batches, 1)
	require.EqualValues(t, 1, batches[0].Sequence)
	require.Equal(t, []byte{0, 1, 2}, finiteLocalMarkers(t, batches))
	for i, env := range batches[0].Envelopes {
		require.Equal(t, times[i], env.CaptureTime, "local timestamps must not round-trip through signed UnixNano")
		require.Equal(t, pipeline.SourcePCAPReplay, env.Source.Kind)
		require.Equal(t, path, env.Source.InputFile)
		require.EqualValues(t, i, env.Source.LogicalSequence)
		require.NotNil(t, env.Source.PacketProvenance)
		require.Equal(t, times[i], env.Source.PacketProvenance.OriginalCapture.Timestamp)
		require.NotEmpty(t, env.Source.ObservationScope.CaptureEpoch())
	}
	require.EqualValues(t, 3, source.Stats().PacketsCaptured)
	require.EqualValues(t, 3, source.Stats().PacketsForwarded)
	require.Zero(t, source.Stats().PacketsDropped)
	require.ErrorContains(t, source.Start(t.Context()), "closed")
}
func TestFiniteLocalSourceBlockedBatchConsumerResumesWithoutDropsOrReorder(t *testing.T) {
	times := make([]time.Time, 32)
	for i := range times {
		times[i] = time.Unix(int64(100-i), 0)
	}
	path := finiteLocalFile(t, false, times...)
	source := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BatchSize: 1, BatchTimeout: time.Hour, BufferSize: 2, BatchBuffer: 1})
	_, done := finiteLocalStart(t, source)
	require.Eventually(t, func() bool { return source.Stats().PacketsForwarded >= 2 }, 5*time.Second, time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("finite owner finished before blocked batch output drained: %v", err)
	default:
	}
	batches := finiteLocalCollect(t, source)
	require.NoError(t, finiteLocalResult(t, done))
	require.Len(t, batches, len(times))
	expected := make([]byte, len(times))
	for i := range expected {
		expected[i] = byte(i)
		require.EqualValues(t, i+1, batches[i].Sequence)
	}
	require.Equal(t, expected, finiteLocalMarkers(t, batches))
	require.Zero(t, source.Stats().PacketsDropped)
	require.Zero(t, source.Stats().CaptureBufferRegularDrops)
	require.Zero(t, source.Stats().CaptureBufferSIPDrops)
}
func TestFiniteLocalSourceLaterCorruptionDrainsAcceptedPrefix(t *testing.T) {
	path := finiteLocalFile(t, false, time.Unix(1, 0), time.Unix(2, 0))
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	require.NoError(t, err)
	for _, value := range []uint32{3, 0, 10, 10} {
		require.NoError(t, binary.Write(file, binary.LittleEndian, value))
	}
	_, err = file.Write([]byte{0, 1})
	require.NoError(t, err)
	require.NoError(t, file.Close())
	source := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BatchSize: 100, BatchTimeout: time.Hour, BufferSize: 8, BatchBuffer: 1})
	_, done := finiteLocalStart(t, source)
	batches := finiteLocalCollect(t, source)
	err = finiteLocalResult(t, done)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.NotErrorIs(t, err, context.Canceled)
	require.Equal(t, []byte{0, 1}, finiteLocalMarkers(t, batches))
	require.EqualValues(t, 2, source.Stats().PacketsForwarded)
	require.Zero(t, source.Stats().PacketsDropped)
}
func TestFiniteLocalSourceExternalCancelJoinsBlockedBatchOutput(t *testing.T) {
	times := make([]time.Time, 32)
	for i := range times {
		times[i] = time.Unix(int64(i), 0)
	}
	source := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{finiteLocalFile(t, false, times...)}, BatchSize: 1, BatchTimeout: time.Hour, BufferSize: 1, BatchBuffer: 1})
	cancel, done := finiteLocalStart(t, source)
	require.Eventually(t, func() bool { return source.Stats().PacketsForwarded >= 2 }, 5*time.Second, time.Millisecond)
	cancel()
	require.ErrorIs(t, finiteLocalResult(t, done), context.Canceled)
	finiteLocalCollect(t, source)
}
func TestFiniteLocalSourceConflictsAndBadHeadersFailBeforeActivation(t *testing.T) {
	path := finiteLocalFile(t, false, time.Unix(1, 0))
	for _, kind := range []string{"explicit live", "injected live", "bad later header"} {
		t.Run(kind, func(t *testing.T) {
			var liveCalled atomic.Bool
			cfg := LocalSourceConfig{OfflineFiles: []string{path}, BufferSize: 8, BatchBuffer: 1}
			switch kind {
			case "explicit live":
				cfg.Interfaces = []string{"any"}
			case "injected live":
				cfg.CaptureInterfaces = func() []pcaptypes.PcapInterface { liveCalled.Store(true); return nil }
			case "bad later header":
				bad := filepath.Join(t.TempDir(), "bad.pcap")
				require.NoError(t, os.WriteFile(bad, []byte("not capture data"), 0600))
				cfg.OfflineFiles = append(cfg.OfflineFiles, bad)
			}
			source := NewLocalSource(cfg)
			require.Error(t, source.Start(t.Context()))
			require.False(t, liveCalled.Load())
			require.Zero(t, source.Stats().PacketsCaptured)
			require.Empty(t, finiteLocalCollect(t, source))
		})
	}
}

type finiteLocalAssembler struct {
	mu         sync.Mutex
	observed   []capture.PacketInfo
	injections chan InjectedPacket
	processed  chan struct{}
	finished   atomic.Bool
}

func (a *finiteLocalAssembler) AssemblePacket(info capture.PacketInfo) bool {
	a.mu.Lock()
	a.observed = append(a.observed, info)
	a.mu.Unlock()
	return true
}
func (a *finiteLocalAssembler) FinishCapture(ctx context.Context) error {
	a.mu.Lock()
	info := a.observed[len(a.observed)-1]
	a.mu.Unlock()
	a.injections <- InjectedPacket{PacketInfo: info, Metadata: &data.PacketMetadata{Protocol: "SIP", Sip: &data.SIPMetadata{CallId: "finite-terminal"}}, AfterProcess: func() { close(a.processed) }}
	<-a.processed
	close(a.injections)
	a.finished.Store(true)
	return nil
}
func TestFiniteLocalSourceFinalTCPInjectionIsConsumedBeforeBatchClosure(t *testing.T) {
	info := buildTCPFlowPacket(t, "192.0.2.1", "192.0.2.2", 40000, 5060, 1)
	path := originalRecordFile(t, layers.LinkTypeEthernet, info.Packet.Data())
	assembler := &finiteLocalAssembler{injections: make(chan InjectedPacket), processed: make(chan struct{})}
	source := NewLocalSource(LocalSourceConfig{OfflineFiles: []string{path}, BatchSize: 1, BatchTimeout: time.Hour, BufferSize: 8, BatchBuffer: 1})
	source.SetTCPAssembler(assembler)
	source.SetTCPInjectionChannel(assembler.injections)
	_, done := finiteLocalStart(t, source)
	batches := finiteLocalCollect(t, source)
	require.NoError(t, finiteLocalResult(t, done))
	require.True(t, assembler.finished.Load())
	require.Len(t, batches, 1)
	require.Len(t, batches[0].Envelopes, 1)
	require.Equal(t, "SIP", batches[0].Envelopes[0].Metadata.Protocol)
	require.Equal(t, pipeline.SourcePCAPReplay, batches[0].Envelopes[0].Source.Kind)
	require.EqualValues(t, 1, source.Stats().PacketsCaptured)
	require.EqualValues(t, 1, source.Stats().PacketsForwarded)
}
