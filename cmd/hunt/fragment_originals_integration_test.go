//go:build all

package hunt

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestHuntVoIPFileReplayPreservesFragmentOriginalsAtProcessor(t *testing.T) {
	const hunterID = "fragment-edge"
	for _, inputKind := range []struct {
		name  string
		ipv6  bool
		vxlan bool
		link  layers.LinkType
	}{
		{"IPv4 Ethernet", false, false, layers.LinkTypeEthernet},
		{"IPv6 Ethernet", true, false, layers.LinkTypeEthernet},
		{"IPv4 Ethernet VXLAN", false, true, layers.LinkTypeEthernet},
		{"IPv6 raw VXLAN", true, true, layers.LinkTypeRaw},
	} {
		t.Run(inputKind.name, func(t *testing.T) {
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			cert, key := voipReplayCertificate(t, dir, hunterID)
			fragments := func(id uint16, user string) [2][]byte {
				t.Helper()
				if !inputKind.vxlan {
					return eventfixture.SIPFragmentFrames(t, inputKind.ipv6, id, user)
				}
				invite := eventfixture.DialogMessage(user, user+"-fragmented", "INVITE sip:peer@example.invalid SIP/2.0", "", "z9hG4bK-"+user, "1 INVITE", "", eventfixture.AudioSDP("192.0.2.1", 10000))
				inner, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 5060, 5060, invite, time.Time{})
				require.NoError(t, err)
				body := append([]byte{0x08, 0, 0, 0, 0, 0, 7, 0}, inner.Packet.Data()...)
				frames := eventfixture.UDPFragmentFrames(t, inputKind.ipv6, id, 4789, body)
				if inputKind.link == layers.LinkTypeRaw {
					for i, frame := range frames {
						frames[i] = frame[14:]
					}
				}
				return frames
			}
			accepted := fragments(42, "selected")
			rejected := fragments(43, "excluded")
			f, err := os.Create(input)
			require.NoError(t, err)
			w := pcapgo.NewWriterNanos(f)
			require.NoError(t, w.WriteFileHeader(65535, inputKind.link))
			at := time.Unix(1_700_000_000, 421)
			write := func(frame []byte, offset time.Duration, omittedPadding int) gopacket.CaptureInfo {
				t.Helper()
				ci := gopacket.CaptureInfo{Timestamp: at.Add(offset), CaptureLength: len(frame), Length: len(frame) + omittedPadding}
				require.NoError(t, w.WritePacket(ci, frame))
				return ci
			}
			tail := write(accepted[1], 0, 3)
			write(rejected[0], time.Second, 0)
			write(accepted[1], 2*time.Second, 3)
			write(rejected[1], 3*time.Second, 0)
			head := write(accepted[0], -time.Millisecond, 5)
			require.NoError(t, f.Close())
			pcap := processor.DefaultPcapWriterConfig()
			pcap.Enabled = true
			pcap.OutputDir = filepath.Join(dir, "calls")
			p, err := processor.New(processor.Config{
				ProcessorID: "voip-file-receiver", ListenAddr: "127.0.0.1:0", WriteFile: output, PcapWriterConfig: pcap,
				FilterFile: filepath.Join(dir, "filters", "filters.yaml"),
				TLSEnabled: true, TLSClientAuth: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key,
			})
			require.NoError(t, err)
			join := startVoIPReplayProcessor(t, p,
				&management.Filter{Id: "selected-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true})
			// Port-specific kernel predicates may omit later fragments. This
			// input uses the full Ethernet capture before SIP selection.
			runVoIPFileReplay(t, hunterID, p.ListenAddr(), input, cert, key, 2,
				"--preserve-fragment-originals", "--sip-port=", "--rtp-port-range=")
			require.EqualValues(t, 2, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
			join()
			readGroups := func(path string) int {
				t.Helper()
				result, err := os.Open(path)
				require.NoError(t, err)
				defer func() { require.NoError(t, result.Close()) }()
				reader, err := pcapgo.NewReader(result)
				require.NoError(t, err)
				require.Equal(t, inputKind.link, reader.LinkType())
				originals := []gopacket.CaptureInfo{tail, head}
				for i := 0; ; i++ {
					frame, info, err := reader.ReadPacketData()
					if err == io.EOF {
						require.Zero(t, i%2, "physical group was split in %s", path)
						return i / 2
					}
					require.NoError(t, err)
					ci := originals[i%2]
					require.Equal(t, accepted[1-i%2], frame)
					require.Equal(t, ci.CaptureLength, info.CaptureLength)
					require.Equal(t, ci.Length, info.Length)
					require.True(t, ci.Timestamp.Equal(info.Timestamp))
				}
			}
			require.Equal(t, 2, readGroups(output))
			calls, err := filepath.Glob(filepath.Join(pcap.OutputDir, "*.pcap"))
			require.NoError(t, err)
			callGroups := 0
			for _, path := range calls {
				callGroups += readGroups(path)
			}
			require.Equal(t, 2, callGroups)
		})
	}
}

func TestHuntVoIPFragmentGroupKeepsItsIndependentRTPSelection(t *testing.T) {
	const hunterID = "fragment-rtp-edge"
	dir := t.TempDir()
	input := filepath.Join(dir, "media.pcap")
	certificate, key := voipReplayCertificate(t, dir, hunterID)
	at := time.Unix(1_700_000_000, 421)
	invite := eventfixture.DialogMessage("origin", "media-dialog", "INVITE sip:peer@example.invalid SIP/2.0", "", "z9hG4bK-media", "1 INVITE", "", eventfixture.AudioSDP("192.0.2.1", 10000))
	signalling, err := eventfixture.NetworkDatagram("192.0.2.1", "192.0.2.2", 5060, 5060, invite, at)
	require.NoError(t, err)
	rtp := make([]byte, 120)
	copy(rtp, []byte{0x80, 0x00, 0, 1, 0, 0, 0, 1, 0, 0, 0, 7})
	fragments := eventfixture.UDPFragmentFrames(t, false, 50, 10000, rtp)
	inputFile, err := os.Create(input)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(inputFile)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	frames := [][]byte{signalling.Packet.Data(), fragments[1], fragments[0]}
	for i, frame := range frames {
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(i) * time.Second), CaptureLength: len(frame), Length: len(frame)}, frame))
	}
	require.NoError(t, inputFile.Close())
	for _, independent := range []bool{false, true} {
		name := "inherited only"
		if independent {
			name = "inherited and direct"
		}
		t.Run(name, func(t *testing.T) {
			receiverDir := t.TempDir()
			output := filepath.Join(receiverDir, "selected.pcap")
			filters := []*management.Filter{{Id: "origin-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "origin", Enabled: true}}
			if independent {
				filters = append(filters, &management.Filter{Id: "media-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.2", Enabled: true})
			}
			p := newVoIPReplayReceiver(t, receiverDir, output, certificate, key, filters...)
			log, err := executeVoIPFileReplay(t, hunterID, p.ListenAddr(), input, certificate, key, 1, "--preserve-fragment-originals", "--sip-port=", "--rtp-port-range=")
			wantFrames, wantProducts := frames, 2
			if independent {
				require.NoError(t, err, "%s", log)
			} else {
				require.Error(t, err, "%s", log)
				require.Contains(t, string(log), "fragment group has inherited selection")
				wantFrames, wantProducts = frames[:1], 1
			}
			require.EqualValues(t, wantProducts, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())
			result, err := os.Open(output)
			require.NoError(t, err)
			defer func() { require.NoError(t, result.Close()) }()
			reader, err := pcapgo.NewReader(result)
			require.NoError(t, err)
			for i, expected := range wantFrames {
				frame, info, err := reader.ReadPacketData()
				require.NoError(t, err)
				require.Equal(t, expected, frame)
				require.True(t, at.Add(time.Duration(i)*time.Second).Equal(info.Timestamp))
			}
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
		})
	}
}
