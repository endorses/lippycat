//go:build tap || all

package tap

import (
	"encoding/binary"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

type fragmentCaptureRecord struct {
	frame []byte
	info  gopacket.CaptureInfo
}

func TestTapVoIPUnifiedPCAPWritesSelectedPhysicalFragments(t *testing.T) {
	for name, ipv6 := range map[string]bool{"IPv4": false, "IPv6": true} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			in, out := filepath.Join(dir, "fragments.pcap"), filepath.Join(dir, "selected.pcap")
			f, err := os.Create(in)
			require.NoError(t, err)
			w := pcapgo.NewWriterNanos(f)
			require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
			accepted := sipFragmentFrames(t, ipv6, 42, "selected")
			rejected := sipFragmentFrames(t, ipv6, 43, "excluded")
			start := time.Unix(1_700_000_000, 421)
			write := func(frame []byte, delta time.Duration, omittedPadding int) fragmentCaptureRecord {
				t.Helper()
				r := fragmentCaptureRecord{frame: frame, info: gopacket.CaptureInfo{
					Timestamp: start.Add(delta), CaptureLength: len(frame), Length: len(frame) + omittedPadding,
				}}
				require.NoError(t, w.WritePacket(r.info, r.frame))
				return r
			}
			// Reverse fragment offset order. The capture order and the physical
			// timestamp order are independent, including across replay progress.
			tail := write(accepted[1], 0, 3)
			write(rejected[0], time.Second, 0)
			write(accepted[1], 2*time.Second, 3) // No new datagram bytes.
			write(rejected[1], 3*time.Second, 0)
			head := write(accepted[0], -time.Millisecond, 5)
			require.NoError(t, f.Close())
			filters := map[string]*management.Filter{
				"selected": {Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: "selected", Revision: 1},
			}
			callDir := filepath.Join(dir, "calls")
			runTapVoIPFileWithCaptureArgs(t, dir, in, out, filters, "--per-call-pcap-dir="+callDir)

			checkTapFragmentPCAP(t, out, []fragmentCaptureRecord{tail, head})
			checkTapFragmentPCAP(t, tapFragmentPCAPIn(t, callDir), []fragmentCaptureRecord{tail, head})

			// Per-call output is a capture retention owner even when unified
			// output is disabled.
			callOnly := t.TempDir()
			runTapVoIPFileWithCaptureArgs(t, callOnly, in, "", filters, "--per-call-pcap-dir="+callOnly)
			checkTapFragmentPCAP(t, tapFragmentPCAPIn(t, callOnly), []fragmentCaptureRecord{tail, head})

			replayDir := t.TempDir()
			replayed := filepath.Join(replayDir, "repeated.pcap")
			runTapVoIPFileWithCaptureArgs(t, replayDir, in, replayed, filters, "--replay-count=2", "--per-call-pcap=false")
			checkTapFragmentPCAP(t, replayed, []fragmentCaptureRecord{tail, head, tail, head})
		})
	}
}

func TestTapVoIPRotatingPCAPWritesSelectedPhysicalFragments(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "fragments.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	frames := udpFragmentFrames(t, false, 44, 6274, make([]byte, 192))
	var expected []fragmentCaptureRecord
	start := time.Unix(1_700_000_000, 195)
	for i, frame := range frames {
		info := gopacket.CaptureInfo{Timestamp: start.Add(time.Duration(i) * time.Second), CaptureLength: len(frame), Length: len(frame) + i}
		require.NoError(t, writer.WritePacket(info, frame))
		expected = append(expected, fragmentCaptureRecord{frame, info})
	}
	require.NoError(t, file.Close())
	rotateDir := filepath.Join(dir, "rotate")
	runTapVoIPFileWithCaptureArgs(t, dir, input, "", map[string]*management.Filter{
		"selected": {Id: "selected", Type: management.FilterType_FILTER_IP_ADDRESS, Enabled: true, Pattern: "192.0.2.1", Revision: 1},
	}, "--auto-rotate-pcap", "--auto-rotate-pcap-dir="+rotateDir, "--per-call-pcap=false")
	checkTapFragmentPCAP(t, tapFragmentPCAPIn(t, rotateDir), expected)
}

func TestTapVoIPRefusesPhysicalFragmentWithoutPCAPTimestamp(t *testing.T) {
	dir := t.TempDir()
	input, output := filepath.Join(dir, "fragments.pcapng"), filepath.Join(dir, "selected.pcap")
	file, err := os.Create(input)
	require.NoError(t, err)
	writer, err := pcapgo.NewNgWriter(file, layers.LinkTypeEthernet)
	require.NoError(t, err)
	parts := sipFragmentFrames(t, false, 42, "selected")
	head, tail := parts[0], parts[1]
	require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{
		Timestamp: time.Unix(1_700_000_000, 421), CaptureLength: len(head), Length: len(head),
	}, head))
	require.NoError(t, writer.Flush())
	// A Simple Packet Block supplies bytes and original length without a
	// physical time. The replay clock can still time its derived analysis.
	size := 16 + (len(tail)+3)&^3
	block := make([]byte, size)
	binary.LittleEndian.PutUint32(block[0:], 3)
	binary.LittleEndian.PutUint32(block[4:], uint32(size))
	binary.LittleEndian.PutUint32(block[8:], uint32(len(tail)))
	copy(block[12:], tail)
	binary.LittleEndian.PutUint32(block[size-4:], uint32(size))
	_, err = file.Write(block)
	require.NoError(t, err)
	require.NoError(t, file.Close())
	log, err := executeTapVoIPFile(t, dir, input, output, map[string]*management.Filter{
		"selected": {Id: "selected", Type: management.FilterType_FILTER_SIP_USER, Enabled: true, Pattern: "selected", Revision: 1},
	}, "--per-call-pcap=false")
	require.Error(t, err)
	require.Contains(t, string(log), "has no physical timestamp")
	stat, err := os.Stat(output)
	require.NoError(t, err)
	require.Zero(t, stat.Size(), "preflight must refuse the group before its first member is written")
}

func tapFragmentPCAPIn(t *testing.T, dir string) string {
	t.Helper()
	var pcaps []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && filepath.Ext(path) == ".pcap" {
			pcaps = append(pcaps, path)
		}
		return err
	})
	require.NoError(t, err)
	require.Len(t, pcaps, 1)
	return pcaps[0]
}

func checkTapFragmentPCAP(t *testing.T, path string, originals []fragmentCaptureRecord) {
	t.Helper()
	result, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, result.Close()) }()
	r, err := pcapgo.NewReader(result)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, r.LinkType())
	for _, expected := range originals {
		got, info, err := r.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, expected.info.CaptureLength, info.CaptureLength)
		require.Equal(t, expected.info.Length, info.Length)
		require.True(t, expected.info.Timestamp.Equal(info.Timestamp))
		require.Equal(t, expected.frame, got)
	}
	_, _, err = r.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)
}

func sipFragmentFrames(t *testing.T, ipv6 bool, id uint16, user string) [2][]byte {
	t.Helper()
	message := eventfixture.DialogMessage(user, user+"-fragmented", "INVITE sip:peer@example.invalid SIP/2.0", "", "z9hG4bK-"+user, "1 INVITE", "", eventfixture.AudioSDP("192.0.2.1", 10000))
	return udpFragmentFrames(t, ipv6, id, 5060, message)
}

func udpFragmentFrames(t *testing.T, ipv6 bool, id, port uint16, message []byte) [2][]byte {
	t.Helper()
	options := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	v4 := &layers.IPv4{Version: 4, TTL: 64, Id: id, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	v6 := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
	var netLayer gopacket.NetworkLayer = v4
	if ipv6 {
		eth.EthernetType, netLayer = layers.EthernetTypeIPv6, v6
	}
	udp := &layers.UDP{SrcPort: layers.UDPPort(port), DstPort: layers.UDPPort(port)}
	require.NoError(t, udp.SetNetworkLayerForChecksum(netLayer))
	datagram := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(datagram, options, udp, gopacket.Payload(message)))
	const split = 64
	whole := datagram.Bytes()
	require.Greater(t, len(whole), split)
	var frames [2][]byte
	for i, part := range [][]byte{whole[:split], whole[split:]} {
		buffer := gopacket.NewSerializeBuffer()
		if ipv6 {
			header := [8]byte{byte(layers.IPProtocolUDP)}
			if i == 0 {
				header[3] = 1
			} else {
				binary.BigEndian.PutUint16(header[2:4], split)
			}
			binary.BigEndian.PutUint32(header[4:], uint32(id))
			v6.NextHeader = layers.IPProtocolIPv6Fragment
			payload := append(header[:], part...)
			require.NoError(t, gopacket.SerializeLayers(buffer, options, eth, v6, gopacket.Payload(payload)))
		} else {
			if i == 0 {
				v4.Flags = layers.IPv4MoreFragments
			} else {
				v4.Flags, v4.FragOffset = 0, split/8
			}
			require.NoError(t, gopacket.SerializeLayers(buffer, options, eth, v4, gopacket.Payload(part)))
		}
		frames[i] = buffer.Bytes()
	}
	return frames
}
