package capture

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func serializeSafetyIPv4(t *testing.T, ip *layers.IPv4) []byte {
	t.Helper()
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ipv4ReassemblySerializer{ip}, gopacket.Payload(ip.Payload)))
	return append([]byte(nil), buffer.Bytes()...)
}

type safetyRecord struct {
	data []byte
	time time.Time
}

func writeSafetyPCAP(t *testing.T, records []safetyRecord) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fragments.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(f)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
	for _, record := range records {
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: record.time, CaptureLength: len(record.data), Length: len(record.data)}, record.data))
	}
	require.NoError(t, f.Close())
	return path
}

type safetyOfflineInterface struct{ *mockPcapInterface }

func (safetyOfflineInterface) IsOffline() bool { return true }

func safetyLoop(t *testing.T, path string, capacity int) ([]PacketInfo, IPv4DefragSnapshot) {
	t.Helper()
	handle, err := pcap.OpenOffline(path)
	require.NoError(t, err)
	defer handle.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	buffer := NewPacketBuffer(ctx, capacity+1)
	defer buffer.Close()
	d, err := NewIPv4DefragmenterWithConfig(IPv4DefragConfig{SweepInterval: time.Hour})
	require.NoError(t, err)
	iface := safetyOfflineInterface{&mockPcapInterface{name: path, handle: handle}}
	captureFromInterface(ctx, iface, "", buffer, d, NewIPv6Defragmenter(), newTelemetryCollector(nil), &sync.Mutex{}, CaptureOptions{ReassembleIPFragments: true})
	buffer.CloseInputs()
	var output []PacketInfo
	for info := range buffer.Receive() {
		output = append(output, info)
	}
	return output, d.Snapshot()
}

func safetyCursor(t *testing.T, path string, filter string) *offlineCursor {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.Close()) })
	cursor, err := newOfflineCursor(t.Context(), pcaptypes.CreateOfflineInterface(f), filter, 0)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, cursor.Close()) })
	return cursor
}

func TestIPv4SafetyThroughCaptureLoopAndOrderedCursor(t *testing.T) {
	payload := []byte("INVITE sip:alice@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n")
	frames := udpFragmentFrames(t, false, 5060, payload)
	bad := append([]byte(nil), frames[0]...)
	bad[len(bad)-1] ^= 1
	base := time.Unix(1700000000, 0)
	for _, conflict := range []bool{false, true} {
		middle := frames[0]
		if conflict {
			middle = bad
		}
		path := writeSafetyPCAP(t, []safetyRecord{{frames[0], base}, {middle, base}, {frames[1], base}})
		output, snapshot := safetyLoop(t, path, 3)
		if conflict {
			require.Empty(t, output, "conflicting fragments cannot produce a positive semantic view")
			require.Equal(t, uint64(1), snapshot.RejectedFragments)
			require.Zero(t, snapshot.CompletedDatagrams)
		} else {
			require.Len(t, output, 1)
			require.Equal(t, payload, output[0].Packet.TransportLayer().LayerPayload())
			require.Equal(t, uint64(1), snapshot.CompletedDatagrams)
		}
		cursor := safetyCursor(t, path, "")
		info, err := cursor.Next(t.Context())
		if conflict {
			require.ErrorContains(t, err, "conflicting IPv4 fragment overlap")
			require.Nil(t, info.Packet)
			require.Zero(t, cursor.ip4.Snapshot().InFlightPayloadBytes)
		} else {
			require.NoError(t, err)
			require.Equal(t, payload, info.Packet.TransportLayer().LayerPayload())
			_, err = cursor.Next(t.Context())
			require.ErrorIs(t, err, io.EOF)
		}
	}
}

func TestIPv4OfflineOrdinaryRecordAdvancesExpiryBeforeBPF(t *testing.T) {
	frames := udpFragmentFrames(t, false, 5060, []byte("INVITE sip:alice@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
	ordinary := securityFragment(0, false, "ordinary")
	ordinary.Id, ordinary.Protocol = 456, layers.IPProtocolTCP
	base := time.Unix(1700000000, 0)
	path := writeSafetyPCAP(t, []safetyRecord{{frames[0], base}, {serializeSafetyIPv4(t, ordinary), base.Add(31 * time.Second)}, {frames[1], base.Add(time.Second)}})
	output, snapshot := safetyLoop(t, path, 3)
	require.Len(t, output, 1, "only the ordinary record survives; backward final fragment cannot revive the old first fragment")
	require.Equal(t, uint64(1), snapshot.ExpiredDatagrams)
	require.Zero(t, snapshot.CompletedDatagrams)
	cursor := safetyCursor(t, path, "ip proto 17")
	_, err := cursor.Next(t.Context())
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, uint64(1), cursor.ip4.Snapshot().ExpiredDatagrams)
	require.Zero(t, cursor.ip4.Snapshot().CompletedDatagrams)
}

func TestIPv4RebuiltViewUsesFirstHeaderAndCompletingCaptureTime(t *testing.T) {
	first := securityFragment(0, true, "ABCDEFGH")
	first.TTL, first.TOS, first.IHL, first.Length = 42, 12, 7, 36
	first.Options = []layers.IPv4Option{{OptionType: 0, OptionLength: 1}}
	first.Padding = make([]byte, 7)
	final := securityFragment(8, false, "IJKL")
	final.TTL, final.TOS = 99, 99
	base := time.Unix(1700000000, 0)
	path := writeSafetyPCAP(t, []safetyRecord{{serializeSafetyIPv4(t, first), base}, {serializeSafetyIPv4(t, final), base.Add(time.Second)}})
	output, _ := safetyLoop(t, path, 2)
	require.Len(t, output, 1)
	cursor := safetyCursor(t, path, "")
	info, err := cursor.Next(t.Context())
	require.NoError(t, err)
	for _, result := range []PacketInfo{output[0], info} {
		ip := result.Packet.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		require.Equal(t, uint8(7), ip.IHL)
		require.Equal(t, uint8(42), ip.TTL)
		require.Equal(t, uint8(12), ip.TOS)
		require.Equal(t, []byte("ABCDEFGHIJKL"), ip.Payload)
		require.Equal(t, make([]byte, 7), ip.Padding)
		require.True(t, base.Add(time.Second).Equal(result.Packet.Metadata().Timestamp))
		require.Equal(t, 40, result.Packet.Metadata().CaptureLength)
	}
}
