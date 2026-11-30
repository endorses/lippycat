package capture

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestCaptureESPContinuationUsesSourceClock(t *testing.T) {
	const spi = 0x801099
	const ttl = 5 * time.Minute
	start := time.Unix(1000000000, 0).UTC()
	first := buildESPNullIPv6Packet(spi, buildMinimalTCPHeader(5060, 5060, []byte("INVITE sip:a@example.test SIP/2.0\r\n")), 6, 2, 12)
	body := buildESPNullIPv6Packet(spi, buildMinimalTCPHeader(5060, 5060, []byte("body continuation")), 59, 2, 12)
	for _, mode := range []string{"live", "live-domain", "file"} {
		t.Run(mode, func(t *testing.T) {
			file, err := os.Create(filepath.Join(t.TempDir(), "evidence.pcap"))
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(file)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			physical := []time.Time{start, start.Add(24 * time.Hour), start.Add(-time.Hour), start.Add(-2 * time.Hour)}
			if mode == "file" {
				physical[1], physical[2] = start.Add(ttl-time.Nanosecond), start.Add(ttl)
			}
			for i, raw := range [][]byte{first, body, body, body} {
				require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: physical[i], Length: len(raw), CaptureLength: len(raw)}, raw))
			}
			require.NoError(t, file.Close())
			handle, err := pcap.OpenOffline(file.Name())
			require.NoError(t, err)
			src := &mockPcapInterface{name: "other", handle: handle}
			var iface pcaptypes.PcapInterface = src
			var record atomic.Int32
			o := CaptureOptions{ESPConfig: &OfflineESPConfig{Enabled: true, ICVSize: 12}, OnOriginalRecord: func() { record.Add(1) }}
			if mode == "live-domain" {
				o.FilterInstaller = scopedTestInstaller{testFilterInstaller{prepare: func(context.Context, *pcap.Handle, string, string) (PreparedFilter, error) {
					return &testPreparedFilter{activate: func() error { return nil }, close: func() error { return nil }}, nil
				}}}
			}
			if mode == "file" {
				iface = safetyOfflineInterface{src}
			}
			now := func() time.Time {
				switch record.Load() {
				case 0, 1:
					return start
				case 2:
					return start.Add(ttl - time.Nanosecond)
				default:
					return start.Add(ttl)
				}
			}
			if mode == "file" {
				now = func() time.Time { return start }
			}
			buf, err := NewPacketBufferWithConfig(t.Context(), PacketBufferConfig{RegularCapacity: 8, LiveObservationNow: now})
			require.NoError(t, err)
			defer buf.Close()
			var startup error
			InitWithBufferReady(t.Context(), []pcaptypes.PcapInterface{iface}, "", buf, func(_ []layers.LinkType, err error) { startup = err }, o)
			require.NoError(t, startup)
			buf.CloseInputs()
			got := map[time.Time]PacketInfo{}
			for info := range buf.Receive() {
				got[info.Packet.Metadata().Timestamp.UTC()] = info
			}
			require.Len(t, got, 4)
			for i, at := range physical {
				info := got[at]
				require.NotNil(t, info.Packet)
				if i < 2 {
					require.NotNil(t, info.Packet.Layer(layers.LayerTypeTCP))
				} else {
					require.Nil(t, info.Packet.Layer(layers.LayerTypeTCP), "expired continuation at record %d", i)
					require.Equal(t, body, info.Packet.Data())
				}
			}
		})
	}
}
