//go:build tap || all

package tap

import (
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

func TestTapVoIPFileSMSKeywordCannotUseAnotherCheckedPath(t *testing.T) {
	for _, path := range []struct {
		name  string
		frame func(*testing.T, []byte, byte) []byte
	}{{"VLAN", tapReplayVLANFrame}, {"VXLAN", tapReplayVXLANFrame}} {
		t.Run(path.name, func(t *testing.T) {
			at := time.Unix(1_700_000_000, 421)
			datagram := func(callID, text string, part byte) []byte {
				body := eventfixture.MultipartSMSMessage(callID, text, 42, part)
				packet, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 5060, 5060, body, at)
				require.NoError(t, err)
				return packet.Packet.Data()
			}
			first, last := datagram("sms-first", "hel", 1), datagram("sms-last", "lo", 2)
			frames := [][]byte{
				path.frame(t, first, 10),
				path.frame(t, last, 20), // Same inner tuple and transaction as the next part.
				path.frame(t, last, 10),
				path.frame(t, first, 30),
				path.frame(t, last, 30),
			}
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "selected.pcap")
			file, err := os.Create(input)
			require.NoError(t, err)
			writer := pcapgo.NewWriterNanos(file)
			require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
			expected := make(map[string]eventfixture.VoIPRecord)
			for i, frame := range frames {
				info := gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(frame), Length: len(frame)}
				require.NoError(t, writer.WritePacket(info, frame))
				if i != 1 {
					expected[string(frame)] = eventfixture.VoIPRecord{Timestamp: info.Timestamp}
				}
			}
			require.NoError(t, file.Close())
			filters := map[string]*management.Filter{
				"alice": {Id: "alice", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true, Revision: 1},
			}
			runTapVoIPFileWithCaptureArgs(t, dir, input, output, filters, "--sip-port=", "--rtp-port-range=", "--per-call-pcap=false", "--sms-keywords=hello")
			checkTapVoIPOriginals(t, output, expected)
		})
	}
}
