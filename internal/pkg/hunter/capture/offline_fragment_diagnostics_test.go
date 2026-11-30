//go:build hunter || all

package capture

import (
	"context"
	"encoding/binary"
	corecapture "github.com/endorses/lippycat/internal/pkg/capture"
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
func requireConsumerFragmentSummary(t *testing.T, s corecapture.OfflineFragmentDiagnostics) {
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

func TestOfflineManagerFragmentDiagnosticsFollowCompletionGeneration(t *testing.T) {
	path := consumerFragmentFile(t, false)
	m := New(Config{HunterID: "fragment-diag", OfflineFiles: []string{path}, BufferSize: 16, ReassembleIPFragments: true}, t.Context())
	t.Cleanup(m.Stop)
	_, known := m.OfflineFragmentDiagnostics()
	require.False(t, known)
	require.NoError(t, m.Start(nil))
	first := m.Completion()
	finiteManagerDrain(t, m)
	require.NoError(t, finiteManagerWait(t, m))
	summary, known := first.OfflineFragmentDiagnostics()
	require.True(t, known)
	requireConsumerFragmentSummary(t, summary)
	current, known := m.OfflineFragmentDiagnostics()
	require.True(t, known)
	require.Equal(t, summary, current)
	summary.IPv4.Rejections.Malformed = 999
	current, _ = first.OfflineFragmentDiagnostics()
	require.Zero(t, current.IPv4.Rejections.Malformed)
	joined := make(chan struct{})
	close(joined)
	require.NoError(t, m.PrepareNextOfflinePass(t.Context(), first, joined))
	require.NoError(t, m.Start(nil))
	finiteManagerDrain(t, m)
	require.NoError(t, finiteManagerWait(t, m))
	next, known := m.OfflineFragmentDiagnostics()
	require.True(t, known)
	requireConsumerFragmentSummary(t, next)
	old, known := first.OfflineFragmentDiagnostics()
	require.True(t, known)
	require.Equal(t, current, old)
}
func TestOfflineManagerFragmentDiagnosticsSurviveRejectedAndCanceledScan(t *testing.T) {
	t.Run("rejected", func(t *testing.T) {
		m := New(Config{HunterID: "rejected", OfflineFiles: []string{consumerFragmentFile(t, true)}, BufferSize: 16, ReassembleIPFragments: true}, t.Context())
		t.Cleanup(m.Stop)
		require.NoError(t, m.Start(nil))
		require.ErrorContains(t, finiteManagerWait(t, m), "overlap")
		summary, known := m.Completion().OfflineFragmentDiagnostics()
		require.True(t, known)
		require.EqualValues(t, 1, summary.IPv4.Rejections.OverlapConflict)
		require.Zero(t, summary.IPv4.InFlightDatagrams)
		require.Zero(t, summary.IPv4.ExpiredDatagrams)
	})
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		records := 0
		m := New(Config{HunterID: "canceled", OfflineFiles: []string{consumerFragmentFile(t, false)}, BufferSize: 16, ReassembleIPFragments: true, OnOriginalRecord: func() {
			records++
			if records == 2 {
				cancel()
			}
		}}, ctx)
		t.Cleanup(m.Stop)
		require.NoError(t, m.Start(nil))
		require.ErrorIs(t, finiteManagerWait(t, m), context.Canceled)
		summary, known := m.Completion().OfflineFragmentDiagnostics()
		require.True(t, known)
		require.Zero(t, summary.IPv4.InFlightDatagrams)
		require.Zero(t, summary.IPv4.ExpiredDatagrams)
	})
}

func TestOfflineCaptureRetainsOriginalFragmentsAcrossPasses(t *testing.T) {
	m := New(Config{HunterID: "exact", OfflineFiles: []string{consumerFragmentFile(t, false)}, BufferSize: 16, ReassembleIPFragments: true, RetainFragmentOriginals: true}, t.Context())
	t.Cleanup(m.Stop)
	for pass := 0; pass < 2; pass++ {
		require.NoError(t, m.Start(nil))
		packets := finiteManagerDrain(t, m)
		require.NoError(t, finiteManagerWait(t, m))
		require.Len(t, packets, 3)
		for family, packet := range packets[:2] {
			group := packet.FragmentOriginalRecords()
			require.Equal(t, 2, group.Len())
			first, _, ci, ordinal, known := group.Record(0)
			require.True(t, known)
			require.Equal(t, byte(4+family*2), first[0]>>4)
			last, _, finalCI, finalOrdinal, known := group.Record(1)
			require.True(t, known)
			require.Equal(t, ordinal+1, finalOrdinal)
			require.Equal(t, finalOrdinal, packet.Provenance.PhysicalOrdinal)
			require.Equal(t, ci.Timestamp.Add(time.Second), finalCI.Timestamp)
			require.Equal(t, first[0], last[0])
		}
		require.Nil(t, packets[2].FragmentOriginalRecords())
		if pass == 0 {
			done := make(chan struct{})
			close(done)
			require.NoError(t, m.PrepareNextOfflinePass(t.Context(), m.Completion(), done))
		}
	}
}
