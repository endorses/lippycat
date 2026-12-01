//go:build tap || all

package tap

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestTapVoIPFileReplayIsolatesMediaByCheckedEncapsulation(t *testing.T) {
	const callID = "shared-physical-call"
	for _, path := range []struct {
		name        string
		outer       func(*testing.T, []byte, byte) []byte
		source, dst string
		family      string
	}{
		{"VLAN", tapReplayVLANFrame, "192.0.2.1", "192.0.2.9", "IP4"},
		{"VXLAN with IPv6 media", tapReplayVXLANFrame, "2001:db8::1", "2001:db8::9", "IP6"},
	} {
		t.Run(path.name, func(t *testing.T) {
			at := time.Unix(1_700_000_000, 421)
			sdp := "v=0\r\nc=IN " + path.family + " " + path.source + "\r\nm=audio 10000 RTP/AVP 0\r\n"
			invite := eventfixture.DialogMessage("chosen", callID, "INVITE sip:peer@example.invalid SIP/2.0", "", "z9hG4bK-chosen", "1 INVITE", "", sdp)
			selected, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 5060, 5060, invite, at)
			require.NoError(t, err)
			reply := eventfixture.DialogMessage("unselected", callID, "SIP/2.0 200 OK", "peer", "z9hG4bK-other", "1 INVITE", "", "")
			sibling, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 5060, 5060, reply, at)
			require.NoError(t, err)
			rtp := tapReplayScopedRTP(t, path.source, path.dst, 1)
			// The first two media records have identical inner bytes. The
			// second checked path gets its own selected dialog later.
			frames := [][]byte{
				path.outer(t, selected.Packet.Data(), 10),
				path.outer(t, rtp, 20),
				path.outer(t, sibling.Packet.Data(), 20),
				path.outer(t, rtp, 10),
				path.outer(t, selected.Packet.Data(), 20),
				path.outer(t, tapReplayScopedRTP(t, path.source, path.dst, 2), 20),
			}
			input := filepath.Join(t.TempDir(), "input.pcap")
			file, err := os.Create(input)
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(file)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			recordTime := func(i int) time.Time { return at.Add(time.Duration(i) * time.Millisecond) }
			for i, frame := range frames {
				info := gopacket.CaptureInfo{Timestamp: recordTime(i), CaptureLength: len(frame), Length: len(frame)}
				require.NoError(t, writer.WritePacket(info, frame))
			}
			require.NoError(t, file.Close())

			records := func(indices ...int) map[string]eventfixture.VoIPRecord {
				expected := make(map[string]eventfixture.VoIPRecord, len(indices))
				for _, i := range indices {
					expected[string(frames[i])] = eventfixture.VoIPRecord{Timestamp: recordTime(i)}
				}
				return expected
			}
			for _, test := range []struct {
				name   string
				direct bool
			}{{"inherited media", false}, {"independent packet selection", true}} {
				t.Run(test.name, func(t *testing.T) {
					dir := t.TempDir()
					output, calls := filepath.Join(dir, "selected.pcap"), filepath.Join(dir, "calls")
					filters := map[string]*management.Filter{
						"chosen-user": {Id: "chosen-user", Type: management.FilterType_FILTER_SIP_USER, Pattern: "chosen", Enabled: true, Revision: 1},
					}
					expected := records(0, 3, 4, 5)
					if test.direct {
						filters["media-ip"] = &management.Filter{Id: "media-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: path.dst, Enabled: true, Revision: 1}
						expected[string(frames[1])] = eventfixture.VoIPRecord{Timestamp: recordTime(1)}
					}
					runTapVoIPFileWithCaptureArgs(t, dir, input, output, filters, "--sip-port=", "--rtp-port-range=", "--per-call-pcap-dir="+calls)
					checkTapVoIPOriginals(t, output, expected)
					allCallFiles, err := filepath.Glob(filepath.Join(calls, "*.pcap"))
					require.NoError(t, err)
					var signalling, media []string
					for _, path := range allCallFiles {
						switch name := filepath.Base(path); {
						case strings.HasSuffix(name, "_"+callID+"_sip.pcap"):
							signalling = append(signalling, path)
						case strings.HasSuffix(name, "_"+callID+"_rtp.pcap"):
							media = append(media, path)
						}
					}
					require.Len(t, signalling, 1, "both selected paths retain one grouped SIP output")
					require.Len(t, media, 1, "both selected paths retain one grouped RTP output")
					checkTapVoIPOriginals(t, signalling[0], records(0, 4))
					checkTapVoIPOriginals(t, media[0], records(3, 5))
				})
			}
		})
	}
}

func tapReplayVLANFrame(t *testing.T, frame []byte, tag byte) []byte {
	t.Helper()
	header := append([]byte(nil), frame[:12]...)
	header = binary.BigEndian.AppendUint16(header, uint16(layers.EthernetTypeDot1Q))
	header = binary.BigEndian.AppendUint16(header, uint16(tag))
	return append(header, frame[12:]...)
}

func tapReplayVXLANFrame(t *testing.T, frame []byte, id byte) []byte {
	t.Helper()
	payload := append([]byte{0x08, 0, 0, 0, 0, 0, id, 0}, frame...)
	packet, err := eventfixture.NetworkDatagram("198.51.100.1", "198.51.100.2", 19000, 4789, payload, time.Time{})
	require.NoError(t, err)
	return packet.Packet.Data()
}

func tapReplayScopedRTP(t *testing.T, source, destination string, sequence byte) []byte {
	t.Helper()
	payload := gopacket.Payload([]byte{0x80, 0, 0, sequence, 0, 0, 0, 1, 0, 0, 0, 7})
	if net.ParseIP(source).To4() != nil {
		packet, err := eventfixture.NetworkDatagram(source, destination, 10000, 20000, payload, time.Time{})
		require.NoError(t, err)
		return packet.Packet.Data()
	}
	ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv6}
	ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP(source), DstIP: net.ParseIP(destination)}
	udp := &layers.UDP{SrcPort: 10000, DstPort: 20000}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, udp, payload))
	return buffer.Bytes()
}
