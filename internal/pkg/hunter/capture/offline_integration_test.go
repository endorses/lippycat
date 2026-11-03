//go:build hunter || all

package capture

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	corecapture "github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/failover"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type finiteManagerRecord struct {
	marker byte
	at     int64
	port   layers.UDPPort
}

func finiteManagerPCAP(t *testing.T, records ...finiteManagerRecord) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for _, record := range records {
		frame := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(frame, gopacket.SerializeOptions{FixLengths: true},
			&layers.Ethernet{SrcMAC: []byte{0, 0, 0, 0, 0, 1}, DstMAC: []byte{0, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4},
			&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}},
			&layers.UDP{SrcPort: 40000, DstPort: record.port}, gopacket.Payload([]byte{record.marker})))
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: time.Unix(record.at, 123), CaptureLength: len(frame.Bytes()), Length: len(frame.Bytes())}, frame.Bytes()))
	}
	require.NoError(t, file.Close())
	return path
}
func finiteManagerWait(t *testing.T, m *Manager) error {
	t.Helper()
	completion := m.Completion()
	require.NotNil(t, completion)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return completion.Wait(ctx)
}
func finiteManagerDrain(t *testing.T, m *Manager) []corecapture.PacketInfo {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var result []corecapture.PacketInfo
	for {
		select {
		case packet, open := <-m.GetPacketBuffer().Receive():
			if !open {
				return result
			}
			result = append(result, packet)
		case <-ctx.Done():
			t.Fatal("finite source did not close its drained output")
			return nil
		}
	}
}
func finiteManagerMarkers(t *testing.T, packets []corecapture.PacketInfo) []byte {
	t.Helper()
	var result []byte
	for _, packet := range packets {
		udp, ok := packet.Packet.TransportLayer().(*layers.UDP)
		require.True(t, ok)
		require.Len(t, udp.Payload, 1)
		result = append(result, udp.Payload[0])
	}
	return result
}
func TestOfflineManagerArgumentOrderDuplicatesBackwardTimesAndDrainEpoch(t *testing.T) {
	first := finiteManagerPCAP(t, finiteManagerRecord{1, 100, 55000}, finiteManagerRecord{2, 50, 55000})
	second := finiteManagerPCAP(t, finiteManagerRecord{3, 75, 55000})
	var originals atomic.Uint64
	files := []string{first, second, first}
	manager := New(Config{HunterID: "finite", OfflineFiles: files, BufferSize: 8, OnOriginalRecord: func() { originals.Add(1) }}, t.Context())
	files[0] = "/missing/caller-mutation.pcap"
	t.Cleanup(manager.Stop)
	require.Nil(t, manager.Completion())
	require.NoError(t, manager.Start(nil))
	require.NoError(t, finiteManagerWait(t, manager))
	require.False(t, manager.CaptureActive())
	epoch := manager.ActiveCaptureEpoch()
	require.NotEmpty(t, epoch)
	require.True(t, manager.OwnsCaptureEpoch(epoch), "producer completion does not retire queued capture authority")
	require.EqualValues(t, 5, originals.Load())
	require.Positive(t, manager.GetPacketBuffer().Snapshot().TotalLength(), "source completion can precede processing of its retained output tail")
	// No consumer has processed these records yet. Completion means source join,
	// not merger/output processing or transport drain.
	packets := finiteManagerDrain(t, manager)
	require.Equal(t, []byte{1, 2, 3, 1, 2}, finiteManagerMarkers(t, packets))
	require.Equal(t, []int64{100, 50, 75, 100, 50}, []int64{packets[0].Packet.Metadata().Timestamp.Unix(), packets[1].Packet.Metadata().Timestamp.Unix(), packets[2].Packet.Metadata().Timestamp.Unix(), packets[3].Packet.Metadata().Timestamp.Unix(), packets[4].Packet.Metadata().Timestamp.Unix()})
	for i, packet := range packets {
		require.Equal(t, epoch, packet.ObservationScope.CaptureEpoch())
		require.True(t, manager.OwnsCaptureEpoch(packet.ObservationScope.CaptureEpoch()))
		require.NotNil(t, packet.Provenance)
		require.EqualValues(t, []uint32{0, 0, 1, 2, 2}[i], packet.SourceIndex)
	}
	buffer := manager.GetPacketBuffer()
	require.ErrorContains(t, manager.Restart(nil), "offline")
	require.ErrorContains(t, manager.ApplyInitialFilters(nil), "offline")
	require.ErrorContains(t, manager.Start(nil), "offline")
	require.Same(t, buffer, manager.GetPacketBuffer())
	require.Equal(t, epoch, manager.ActiveCaptureEpoch())
	require.EqualValues(t, 5, originals.Load(), "policy restart must never rewind a finite pass")
}
func TestOfflineManagerOriginalReadsAreDistinctFromBPFDelivery(t *testing.T) {
	path := finiteManagerPCAP(t, finiteManagerRecord{1, 1, 55000}, finiteManagerRecord{2, 2, 55001}, finiteManagerRecord{3, 3, 55000})
	var originals atomic.Uint64
	manager := New(Config{HunterID: "finite", OfflineFiles: []string{path}, BaseFilter: "udp dst port 55000", BufferSize: 8, OnOriginalRecord: func() { originals.Add(1) }}, t.Context())
	t.Cleanup(manager.Stop)
	require.NoError(t, manager.Start(nil))
	require.NoError(t, finiteManagerWait(t, manager))
	packets := finiteManagerDrain(t, manager)
	require.Equal(t, []byte{1, 3}, finiteManagerMarkers(t, packets))
	require.EqualValues(t, 3, originals.Load())
	require.Zero(t, manager.GetPacketBuffer().GetDropped())
	require.Zero(t, manager.GetPacketBuffer().GetSIPDropped())
}
func TestOfflineManagerBackpressureCancellationJoinsWithoutDrops(t *testing.T) {
	records := make([]finiteManagerRecord, 64)
	for i := range records {
		records[i] = finiteManagerRecord{byte(i), int64(i), 55000}
	}
	path := finiteManagerPCAP(t, records...)
	var originals atomic.Uint64
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	manager := New(Config{HunterID: "finite", OfflineFiles: []string{path}, BufferSize: 1, SIPBufferSize: 1, OnOriginalRecord: func() { originals.Add(1) }}, ctx)
	t.Cleanup(manager.Stop)
	require.NoError(t, manager.Start(nil))
	require.Eventually(t, func() bool { return originals.Load() >= 4 }, 5*time.Second, time.Millisecond, "producer must reach bounded output pressure")
	require.Less(t, originals.Load(), uint64(len(records)), "unconsumed finite input must backpressure, not eagerly read every record")
	select {
	case <-manager.Completion().Done():
		t.Fatal("source finished despite undrained bounded output")
	default:
	}
	cancel()
	require.ErrorIs(t, finiteManagerWait(t, manager), context.Canceled)
	require.Zero(t, manager.GetPacketBuffer().GetDropped())
	require.Zero(t, manager.GetPacketBuffer().GetSIPDropped())
}
func TestOfflineManagerCleanEOFVersusLateCorruption(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "clean", true: "truncated after accepted record"}[corrupt], func(t *testing.T) {
			path := finiteManagerPCAP(t, finiteManagerRecord{1, 1, 55000})
			if corrupt {
				file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
				require.NoError(t, err)
				for _, value := range []uint32{2, 0, 10, 10} {
					require.NoError(t, binary.Write(file, binary.LittleEndian, value))
				}
				_, err = file.Write([]byte{0, 1})
				require.NoError(t, err)
				require.NoError(t, file.Close())
			}
			manager := New(Config{HunterID: "finite", OfflineFiles: []string{path}, BufferSize: 8}, t.Context())
			t.Cleanup(manager.Stop)
			require.NoError(t, manager.Start(nil))
			err := finiteManagerWait(t, manager)
			if corrupt {
				require.Error(t, err)
				require.NotErrorIs(t, err, context.Canceled)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, []byte{1}, finiteManagerMarkers(t, finiteManagerDrain(t, manager)))
		})
	}
}
func TestOfflineManagerInvalidLaterSourcePreventsActivation(t *testing.T) {
	path := finiteManagerPCAP(t, finiteManagerRecord{1, 1, 55000})
	bad := filepath.Join(t.TempDir(), "bad.pcap")
	require.NoError(t, os.WriteFile(bad, []byte("not capture data"), 0600))
	var originals atomic.Uint64
	manager := New(Config{HunterID: "finite", OfflineFiles: []string{path, bad}, BufferSize: 8, OnOriginalRecord: func() { originals.Add(1) }}, t.Context())
	t.Cleanup(manager.Stop)
	require.Error(t, manager.Start(nil))
	require.Empty(t, manager.ActiveCaptureEpoch())
	require.Zero(t, originals.Load(), "all source headers are prepared before the first record is read")
}
func TestOfflineManagerProcessorPreparationNeverResolvesOrExcludesLivePeers(t *testing.T) {
	path := finiteManagerPCAP(t, finiteManagerRecord{1, 1, 55555})
	var resolutions atomic.Uint64
	endpoint := failover.Endpoint{Address: "must-not-resolve.invalid:55555"}
	manager := New(Config{HunterID: "finite", OfflineFiles: []string{path}, BufferSize: 8, ProcessorAddr: endpoint.Address, Processors: []failover.Endpoint{endpoint}, ResolveProcessor: func(context.Context, string) ([]netip.Addr, error) {
		resolutions.Add(1)
		return nil, errors.New("unexpected live endpoint resolution")
	}}, t.Context())
	t.Cleanup(manager.Stop)
	require.NoError(t, manager.PrepareProcessor(t.Context(), endpoint, nil))
	require.Zero(t, resolutions.Load())
	require.NoError(t, manager.Start(nil))
	require.NoError(t, finiteManagerWait(t, manager))
	require.Equal(t, []byte{1}, finiteManagerMarkers(t, finiteManagerDrain(t, manager)), "offline records on the processor's port are not live self-traffic")
	require.Zero(t, resolutions.Load())
}
