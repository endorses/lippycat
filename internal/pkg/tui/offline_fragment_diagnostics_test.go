//go:build tui || all

package tui

import (
	"encoding/binary"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/offline"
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

func TestOfflineWatchFragmentDiagnosticsSurvivePreparedReplayAndRevisions(t *testing.T) {
	cfg := OfflineAnalysisConfig{Inputs: []string{consumerFragmentFile(t, false)}, EventCapacity: 32, MaxCalls: 8}
	var base *offlineIndexedSession
	owner, completed, err := indexOfflineProgressiveDataset(t.Context(), testOfflineStorage(t), 801, cfg, nil, func(s *offlineIndexedSession) error {
		base = s
		require.True(t, s.FragmentDiagnosticsKnown)
		requireConsumerFragmentSummary(t, s.FragmentDiagnostics)
		return nil
	})
	require.NoError(t, err)
	require.Same(t, base, owner)
	defer func() { require.NoError(t, owner.Close()) }()
	require.True(t, completed.FragmentDiagnosticsKnown)
	requireConsumerFragmentSummary(t, completed.FragmentDiagnostics)
	require.Equal(t, owner.FragmentDiagnostics, completed.FragmentDiagnostics, "analysis replay is not another physical scan")
	copy := snapshotOfflineRevision(owner)
	copy.FragmentDiagnostics.IPv4.Rejections.Malformed = 999
	require.Zero(t, owner.FragmentDiagnostics.IPv4.Rejections.Malformed)
	require.Equal(t, offline.BaseRevision, owner.Dataset.Revision())
	require.Equal(t, offline.CompletedRevision, completed.Revision)
}
func TestOfflineWatchFragmentDiagnosticsReachModelAndIgnoreFailedOrCanceledReplacement(t *testing.T) {
	m, open := offlineLifecycleModel(t)
	open.Config.Inputs = []string{consumerFragmentFile(t, false)}
	m, cmd := m.openOffline(open)
	result := offlineWorker(t, cmd)().(offlineOpenCompleteMsg)
	require.NoError(t, result.err)
	m, _ = m.completeOffline(result)
	summary := m.uiState.StatisticsView.GetDropSummary()
	requireConsumerFragmentSummary(t, capture.OfflineFragmentDiagnostics{IPv4: summary.IPv4Defrag, IPv6: summary.IPv6Defrag})
	require.Zero(t, summary.TotalDrops)
	// A missing replacement cannot publish its empty/unavailable counters.
	failed := open
	failed.Config.Inputs = []string{filepath.Join(t.TempDir(), "missing.pcap")}
	m, cmd = m.openOffline(failed)
	result = offlineWorker(t, cmd)().(offlineOpenCompleteMsg)
	require.Error(t, result.err)
	m, _ = m.completeOffline(result)
	require.Equal(t, summary.IPv4Defrag, m.uiState.StatisticsView.GetDropSummary().IPv4Defrag)
	require.Equal(t, summary.IPv6Defrag, m.uiState.StatisticsView.GetDropSummary().IPv6Defrag)
	// A fully scanned zero-fragment candidate still cannot overwrite the current
	// dataset after the user cancels its publication.
	_, empty := offlineLifecycleModel(t)
	canceled := open
	canceled.Config.Inputs = empty.Config.Inputs
	m, cmd = m.openOffline(canceled)
	result = offlineWorker(t, cmd)().(offlineOpenCompleteMsg)
	require.NoError(t, result.err)
	require.True(t, result.session.FragmentDiagnosticsKnown)
	require.Zero(t, result.session.FragmentDiagnostics.IPv4.ObservedFragments)
	m.offlineProgress.State = offline.Cancelling
	m, _ = m.completeOffline(result)
	require.Equal(t, summary.IPv4Defrag, m.uiState.StatisticsView.GetDropSummary().IPv4Defrag)
	require.Equal(t, summary.IPv6Defrag, m.uiState.StatisticsView.GetDropSummary().IPv6Defrag)
}
