package source

import (
	"encoding/binary"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func consumerFragmentFile(t *testing.T, conflict bool) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fragments.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
	udp := make([]byte, 24)
	binary.BigEndian.PutUint16(udp, 5060)
	binary.BigEndian.PutUint16(udp[2:], 5060)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], []byte("bounded-payload!"))
	write := func(data []byte, at int64) {
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(at, 0), CaptureLength: len(data), Length: len(data)}, data))
	}
	ipv4 := func(id uint16, offset int, more bool, payload []byte) []byte {
		ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2), Id: id, FragOffset: uint16(offset / 8)}
		if more {
			ip.Flags = layers.IPv4MoreFragments
		}
		b := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true}, ip, gopacket.Payload(payload)))
		return append([]byte(nil), b.Bytes()...)
	}
	ipv6 := func(id uint32, offset int, more bool, payload []byte) []byte {
		data := make([]byte, 48+len(payload))
		data[0] = 0x60
		binary.BigEndian.PutUint16(data[4:], uint16(8+len(payload)))
		data[6], data[7] = 44, 64
		copy(data[8:24], net.ParseIP("2001:db8::1").To16())
		copy(data[24:40], net.ParseIP("2001:db8::2").To16())
		data[40] = 17
		bits := uint16(offset)
		if more {
			bits |= 1
		}
		binary.BigEndian.PutUint16(data[42:], bits)
		binary.BigEndian.PutUint32(data[44:], id)
		copy(data[48:], payload)
		return data
	}
	write(ipv4(1, 0, true, udp[:16]), 1)
	if conflict {
		changed := append([]byte(nil), udp[:16]...)
		changed[8] ^= 1
		write(ipv4(1, 0, true, changed), 2)
	} else {
		write(ipv6(1, 0, true, udp[:16]), 1)
		write(ipv4(2, 0, true, udp[:16]), 2)
		write(ipv4(2, 16, false, udp[16:]), 3)
		write(ipv6(2, 0, true, udp[:16]), 4)
		write(ipv6(2, 16, false, udp[16:]), 5)
		write(ipv4(3, 0, false, udp), 100)
	}
	require.NoError(t, file.Close())
	return path
}
func requireConsumerFragmentSummary(t *testing.T, s capture.OfflineFragmentDiagnostics) {
	t.Helper()
	require.EqualValues(t, 3, s.IPv4.ObservedFragments)
	require.EqualValues(t, 1, s.IPv4.CompletedDatagrams)
	require.EqualValues(t, 1, s.IPv4.ExpiredDatagrams)
	require.EqualValues(t, 3, s.IPv6.ObservedFragments)
	require.EqualValues(t, 1, s.IPv6.CompletedDatagrams)
	require.EqualValues(t, 1, s.IPv6.ExpiredDatagrams)
	require.Zero(t, s.IPv4.InFlightDatagrams)
	require.Zero(t, s.IPv4.InFlightFragments)
	require.Zero(t, s.IPv4.InFlightPayloadBytes)
	require.Zero(t, s.IPv6.RetainedDatagrams)
	require.Zero(t, s.IPv6.InFlightFragments)
	require.Zero(t, s.IPv6.InFlightPayloadBytes)
}

func TestLocalOfflineFragmentDiagnosticsBindActualCaptureEpoch(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{ProcessorID: "fragment-diag", OfflineFiles: []string{consumerFragmentFile(t, false)}, ProtocolMode: "voip", BufferSize: 16, BatchSize: 16, BatchBuffer: 4})
	epoch, _, known := s.OfflineFragmentDiagnostics()
	require.Empty(t, epoch)
	require.False(t, known)
	_, done := finiteLocalStart(t, s)
	finiteLocalCollect(t, s)
	require.NoError(t, finiteLocalResult(t, done))
	epoch, summary, known := s.OfflineFragmentDiagnostics()
	require.True(t, known)
	require.NotEmpty(t, epoch)
	require.Equal(t, s.CurrentCaptureEpoch(), epoch)
	requireConsumerFragmentSummary(t, summary)
	require.EqualValues(t, 7, s.Stats().PacketsCaptured, "fragment outcomes are not additional raw captures")
	summary.IPv6.Rejections.Invalidated = 999
	_, copy, known := s.OfflineFragmentDiagnostics()
	require.True(t, known)
	require.Zero(t, copy.IPv6.Rejections.Invalidated)
	s.Stop()
}
func TestLocalOfflineFragmentDiagnosticsAvailableOnRejectedScan(t *testing.T) {
	s := NewLocalSource(LocalSourceConfig{ProcessorID: "fragment-rejected", OfflineFiles: []string{consumerFragmentFile(t, true)}, ProtocolMode: "voip", BufferSize: 16, BatchSize: 16, BatchBuffer: 4})
	_, done := finiteLocalStart(t, s)
	finiteLocalCollect(t, s)
	require.ErrorContains(t, finiteLocalResult(t, done), "overlap")
	epoch, summary, known := s.OfflineFragmentDiagnostics()
	require.True(t, known)
	require.Equal(t, s.CurrentCaptureEpoch(), epoch)
	require.EqualValues(t, 1, summary.IPv4.Rejections.OverlapConflict)
	require.Zero(t, summary.IPv4.InFlightDatagrams)
	require.Zero(t, summary.IPv4.ExpiredDatagrams)
	s.Stop()
}
