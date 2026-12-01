//go:build all

package hunt

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHuntVoIPFileReplayIsolatesMediaByCheckedEncapsulation(t *testing.T) {
	const hunterID, callID = "file-scope-edge", "shared-physical-call"
	for _, path := range []struct {
		name        string
		outer       func(*testing.T, []byte, byte) []byte
		source, dst string
		ipFamily    string
	}{
		{"VLAN", hunterReplayVLANFrame, "192.0.2.1", "192.0.2.9", "IP4"},
		{"VXLAN with IPv6 media", hunterReplayVXLANFrame, "2001:db8::1", "2001:db8::9", "IP6"},
	} {
		t.Run(path.name, func(t *testing.T) {
			dir := t.TempDir()
			input := filepath.Join(dir, "calls.pcap")
			cert, key := voipReplayCertificate(t, dir, hunterID)
			at := time.Unix(1_700_000_000, 421)
			sdp := "v=0\r\nc=IN " + path.ipFamily + " " + path.source + "\r\nm=audio 10000 RTP/AVP 0\r\n"
			invite := eventfixture.DialogMessage("chosen", callID, "INVITE sip:peer@example.invalid SIP/2.0", "", "z9hG4bK-chosen", "1 INVITE", "", sdp)
			selected, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 5060, 5060, invite, at)
			require.NoError(t, err)
			reply := eventfixture.DialogMessage("unselected", callID, "SIP/2.0 200 OK", "peer", "z9hG4bK-other", "1 INVITE", "", "")
			sibling, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 5060, 5060, reply, at)
			require.NoError(t, err)
			rtp := hunterReplayScopedRTP(t, path.source, path.dst)
			// The media records have identical inner bytes. Only the checked
			// encapsulation differs between the two replay observations.
			frames := [][]byte{
				path.outer(t, selected.Packet.Data(), 10),
				path.outer(t, rtp, 20),
				path.outer(t, sibling.Packet.Data(), 20),
				path.outer(t, rtp, 10),
			}
			file, err := os.Create(input)
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(file)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			for i, frame := range frames {
				info := gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(frame), Length: len(frame)}
				require.NoError(t, writer.WritePacket(info, frame))
			}
			require.NoError(t, file.Close())

			type observation struct {
				callID    string
				rtp       bool
				direct    []string
				inherited []string
			}
			for _, test := range []struct {
				name   string
				direct bool
			}{{"inherited media", false}, {"independent packet selection", true}} {
				t.Run(test.name, func(t *testing.T) {
					out := t.TempDir()
					filters := []*management.Filter{{Id: "chosen-user", Type: management.FilterType_FILTER_SIP_USER, Pattern: "chosen", Enabled: true}}
					expected := map[int64]observation{
						at.UnixNano():                           {callID: callID, direct: []string{"chosen-user"}},
						at.Add(3 * time.Millisecond).UnixNano(): {callID: callID, rtp: true, inherited: []string{"chosen-user"}},
					}
					if test.direct {
						filters = append(filters, &management.Filter{Id: "media-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: path.dst, Enabled: true})
						expected[at.Add(time.Millisecond).UnixNano()] = observation{rtp: true, direct: []string{"media-ip"}}
						picked := expected[at.Add(3*time.Millisecond).UnixNano()]
						picked.direct = []string{"media-ip"}
						expected[at.Add(3*time.Millisecond).UnixNano()] = picked
					}
					receiver := newVoIPReplayReceiver(t, out, filepath.Join(out, "selected.pcap"), cert, key, filters...)
					batches := observeVoIPReplay(t, receiver)
					runVoIPFileReplay(t, hunterID, receiver.ListenAddr(), input, cert, key, 1, "--sip-port=", "--rtp-port-range=", "--buffer-size=32")
					require.EqualValues(t, len(expected), receiver.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					for len(expected) != 0 {
						select {
						case batch := <-batches:
							require.Equal(t, hunterID, batch.HunterId)
							for _, packet := range batch.Packets {
								captured, err := packetwire.PacketOriginalCaptureTime(packet)
								require.NoError(t, err)
								want, found := expected[captured.UnixNano()]
								require.True(t, found, "unexpected or duplicated packet at %v", captured)
								delete(expected, captured.UnixNano())
								require.Equal(t, want.callID, packet.Metadata.GetSip().GetCallId())
								require.Equal(t, want.rtp, packet.Metadata.GetRtp() != nil)
								require.Equal(t, want.direct, packet.DirectMatchedFilterIds)
								require.Equal(t, want.inherited, packet.InheritedMatchedFilterIds)
							}
						case <-ctx.Done():
							t.Fatalf("missing %d selected observations", len(expected))
						}
					}
				})
			}
		})
	}
}

func hunterReplayVLANFrame(t *testing.T, frame []byte, tag byte) []byte {
	t.Helper()
	header := append([]byte(nil), frame[:12]...)
	header = binary.BigEndian.AppendUint16(header, uint16(layers.EthernetTypeDot1Q))
	header = binary.BigEndian.AppendUint16(header, uint16(tag))
	return append(header, frame[12:]...)
}

func hunterReplayVXLANFrame(t *testing.T, frame []byte, id byte) []byte {
	t.Helper()
	payload := append([]byte{0x08, 0, 0, 0, 0, 0, id, 0}, frame...)
	packet, err := eventfixture.NetworkDatagram("198.51.100.1", "198.51.100.2", 19000, 4789, payload, time.Time{})
	require.NoError(t, err)
	return packet.Packet.Data()
}

func hunterReplayScopedRTP(t *testing.T, source, destination string) []byte {
	t.Helper()
	body := gopacket.Payload([]byte{0x80, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 7})
	if net.ParseIP(source).To4() != nil {
		packet, err := eventfixture.NetworkDatagram(source, destination, 10000, 20000, body, time.Time{})
		require.NoError(t, err)
		return packet.Packet.Data()
	}
	ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv6}
	ip := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: net.ParseIP(source), DstIP: net.ParseIP(destination)}
	udp := &layers.UDP{SrcPort: 10000, DstPort: 20000}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, udp, body))
	return buffer.Bytes()
}
