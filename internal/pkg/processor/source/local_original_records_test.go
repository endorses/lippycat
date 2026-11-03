package source

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func originalRecordFile(t *testing.T, link layers.LinkType, frames ...[]byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "records.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriter(f)
	require.NoError(t, writer.WriteFileHeader(65535, link))
	for i, frame := range frames {
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(100, int64(i)), CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	require.NoError(t, f.Close())
	return path
}
func originalRecordBatch(t *testing.T, s *LocalSource) *PacketBatch {
	t.Helper()
	select {
	case batch := <-s.Batches():
		require.NotNil(t, batch)
		return batch
	case <-time.After(5 * time.Second):
		t.Fatal("captured record did not reach local batching")
		return nil
	}
}
func startOriginalRecordSource(t *testing.T, s *LocalSource) (context.CancelFunc, <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Start(ctx) }()
	t.Cleanup(cancel)
	return cancel, done
}
func finishOriginalRecordSource(t *testing.T, cancel context.CancelFunc, done <-chan error) {
	t.Helper()
	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("local capture did not join")
	}
}

func TestLocalOriginalRecordsIgnoreSyntheticSIPAndPreserveRestartTotal(t *testing.T) {
	packet := buildTCPFlowPacket(t, "192.0.2.1", "192.0.2.2", 41000, 80, 1)
	path := originalRecordFile(t, layers.LinkTypeEthernet, packet.Packet.Data())
	s := NewLocalSource(LocalSourceConfig{BatchSize: 1, BatchTimeout: time.Millisecond, BufferSize: 8, BatchBuffer: 4})
	s.config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&terminalOfflineFixture{localCaptureFixture{path: path}}}
	}
	injected := make(chan InjectedPacket, 1)
	s.SetTCPInjectionChannel(injected)
	cancel, done := startOriginalRecordSource(t, s)
	original := originalRecordBatch(t, s)
	require.Len(t, original.Envelopes, 1)
	waitTerminalCapture(t, s.captureDone)
	require.EqualValues(t, 1, s.Stats().PacketsCaptured)
	injected <- InjectedPacket{PacketInfo: packet, Metadata: &data.PacketMetadata{Protocol: "SIP", Sip: &data.SIPMetadata{CallId: "synthetic-reconstruction"}}}
	reconstructed := originalRecordBatch(t, s)
	require.Len(t, reconstructed.Envelopes, 1)
	wire, err := reconstructed.ToProtoBatchE()
	require.NoError(t, err)
	require.Equal(t, "synthetic-reconstruction", wire.Packets[0].Metadata.Sip.CallId)
	require.EqualValues(t, 1, s.Stats().PacketsCaptured, "synthetic output is not another backend record")
	require.EqualValues(t, 1, reconstructed.Stats.TotalCaptured, "published batch stats retain original-record units")
	require.EqualValues(t, 2, s.Stats().PacketsForwarded)
	require.NoError(t, s.SetBPFFilter("tcp"))
	replayed := originalRecordBatch(t, s)
	require.Len(t, replayed.Envelopes, 1)
	waitTerminalCapture(t, s.captureDone)
	require.EqualValues(t, 2, s.Stats().PacketsCaptured, "reopened sources add originals without resetting the source lifetime")
	require.EqualValues(t, 2, replayed.Stats.TotalCaptured)
	finishOriginalRecordSource(t, cancel, done)
}

func TestLocalOriginalRecordsCountBeforeQueueRefusalAndConsumerDemand(t *testing.T) {
	frame := buildTCPFlowPacket(t, "192.0.2.1", "192.0.2.2", 41000, 80, 1).Packet.Data()
	const records = 128
	frames := make([][]byte, records)
	for i := range frames {
		frames[i] = frame
	}
	path := originalRecordFile(t, layers.LinkTypeEthernet, frames...)
	s := NewLocalSource(LocalSourceConfig{BufferSize: 1, SIPBufferSize: 1, BatchBuffer: 1})
	s.config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&terminalOfflineFixture{localCaptureFixture{path: path}}}
	}
	entered, release := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	var once sync.Once
	s.SetPacketDemand(func() bool { once.Do(func() { close(entered) }); <-release; return false })
	cancel, done := startOriginalRecordSource(t, s)
	waitTerminalCapture(t, entered)
	waitTerminalCapture(t, s.captureDone)
	stats := s.Stats()
	require.EqualValues(t, records, stats.PacketsCaptured, "every backend record counts while downstream consumer is blocked")
	require.Positive(t, stats.CaptureBufferRegularDrops+stats.CaptureBufferSIPDrops, "fixture actually refuses capture queue entries")
	require.Zero(t, stats.PacketsForwarded)
	unblock()
	finishOriginalRecordSource(t, cancel, done)
}

func originalUDPFragments(t *testing.T) [][]byte {
	t.Helper()
	payload := []byte("INVITE sip:test@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n")
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp, 40000)
	binary.BigEndian.PutUint16(udp[2:], 5060)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload)
	var frames [][]byte
	for i, part := range [][]byte{udp[:24], udp[24:]} {
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, Id: 42, SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("192.0.2.2")}
		if i == 0 {
			ip.Flags = layers.IPv4MoreFragments
		} else {
			ip.FragOffset = 3
		}
		b := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, gopacket.Payload(part)))
		frames = append(frames, append([]byte(nil), b.Bytes()...))
	}
	return frames
}

func TestLocalOriginalRecordsCountFragmentsBeforeReassembly(t *testing.T) {
	frames := originalUDPFragments(t)
	path := originalRecordFile(t, layers.LinkTypeRaw, frames...)
	s := NewLocalSource(LocalSourceConfig{ProtocolMode: "voip", BatchSize: 1, BatchTimeout: time.Millisecond, BufferSize: 8, BatchBuffer: 4})
	s.config.CaptureInterfaces = func() []pcaptypes.PcapInterface {
		return []pcaptypes.PcapInterface{&terminalOfflineFixture{localCaptureFixture{path: path}}}
	}
	cancel, done := startOriginalRecordSource(t, s)
	batch := originalRecordBatch(t, s)
	require.Len(t, batch.Envelopes, 1, "fragments reconstruct one delivered datagram")
	waitTerminalCapture(t, s.captureDone)
	require.EqualValues(t, 2, s.Stats().PacketsCaptured, "both original fragments count; reassembled output adds nothing")
	require.EqualValues(t, 2, batch.Stats.TotalCaptured)
	finishOriginalRecordSource(t, cancel, done)
}
