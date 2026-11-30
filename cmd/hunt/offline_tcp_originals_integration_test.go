//go:build all

package hunt

import (
	"bytes"
	"io"
	"net"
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

type tcpReplayRecord struct {
	data []byte
	info gopacket.CaptureInfo
}

func TestHuntVoIPFileReplayPreservesTCPOriginalsAtProcessor(t *testing.T) {
	const hunterID, callID, passes = "tcp-original-edge", "tcp-original-call", 2
	for _, family := range []struct {
		name string
		ipv6 bool
	}{{name: "IPv4"}, {name: "IPv6", ipv6: true}} {
		t.Run(family.name, func(t *testing.T) {
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			cert, key := voipReplayCertificate(t, dir, hunterID)
			invite := eventfixture.DialogMessage("selected", callID, "INVITE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-1", "1 INVITE", "", "")
			inherited := eventfixture.DialogMessage("unknown", callID, "UPDATE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-2", "2 UPDATE", "", "")
			coalesced := eventfixture.DialogMessage("selected", callID, "UPDATE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-3", "3 UPDATE", "", "")
			excluded := eventfixture.DialogMessage("excluded", "excluded-neighbor", "INVITE sip:peer@example.invalid SIP/2.0", "remote", "z9hG4bK-excluded", "1 INVITE", "", "")
			cut := len(invite) / 2
			payloads := [][]byte{invite[:cut], invite[cut:], inherited, append(bytes.Clone(coalesced), excluded...)}
			written := make([]tcpReplayRecord, len(payloads))
			f, err := os.Create(input)
			require.NoError(t, err)
			w := pcapgo.NewWriterNanos(f)
			require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeEthernet))
			at := time.Unix(1_700_000_000, 942_143_567)
			sequence := uint32(109)
			for i, payload := range payloads {
				frame := replayTCPEthernetFrame(t, family.ipv6, sequence, payload)
				sequence += uint32(len(payload))
				ci := gopacket.CaptureInfo{Timestamp: at.Add(time.Duration(i) * time.Second), CaptureLength: len(frame), Length: len(frame)}
				if i == 1 {
					ci.Timestamp = at.Add(-time.Millisecond)
				}
				require.NoError(t, w.WritePacket(ci, frame))
				written[i] = tcpReplayRecord{frame, ci}
			}
			require.NoError(t, f.Close())

			pcap := processor.DefaultPcapWriterConfig()
			pcap.Enabled, pcap.OutputDir = true, filepath.Join(dir, "calls")
			p, err := processor.New(processor.Config{
				ProcessorID: "tcp-original-receiver", ListenAddr: "127.0.0.1:0", WriteFile: output, PcapWriterConfig: pcap,
				FilterFile: filepath.Join(dir, "filters", "filters.yaml"),
				TLSEnabled: true, TLSClientAuth: true, TLSCAFile: cert, TLSCertFile: cert, TLSKeyFile: key,
			})
			require.NoError(t, err)
			join := startVoIPReplayProcessor(t, p, &management.Filter{Id: "selected-rule", Type: management.FilterType_FILTER_SIP_USER, Pattern: "selected", Enabled: true})
			runVoIPFileReplay(t, hunterID, p.ListenAddr(), input, cert, key, passes, "--preserve-tcp-originals")
			require.EqualValues(t, passes*3, p.GetStats().PacketWorkCounters.GetProcessedPacketProducts())

			// Check the accepted outputs before stopping the processor. A clean
			// transport EOF must join the accepted PCAP work for each pass.
			require.Equal(t, passes, checkForwardedTCPRecords(t, output, written, inherited, coalesced))
			calls, err := filepath.Glob(filepath.Join(pcap.OutputDir, "*.pcap"))
			require.NoError(t, err)
			var callPasses int
			for _, path := range calls {
				callPasses += checkForwardedTCPRecords(t, path, written, inherited, coalesced)
			}
			require.Equal(t, passes, callPasses)
			join()
		})
	}
}

func replayTCPEthernetFrame(t *testing.T, ipv6 bool, sequence uint32, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4}
	tcp := &layers.TCP{SrcPort: 5060, DstPort: 5060, Seq: sequence, ACK: true, PSH: true, Window: 1024}
	var network gopacket.SerializableLayer
	if ipv6 {
		ip := &layers.IPv6{Version: 6, NextHeader: layers.IPProtocolTCP, HopLimit: 64, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		network, eth.EthernetType = ip, layers.EthernetTypeIPv6
	} else {
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("192.0.2.2")}
		require.NoError(t, tcp.SetNetworkLayerForChecksum(ip))
		network = ip
	}
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, network, tcp, gopacket.Payload(payload)))
	return buffer.Bytes()
}

func checkForwardedTCPRecords(t *testing.T, path string, physical []tcpReplayRecord, inherited, coalesced []byte) int {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	r, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, r.LinkType())
	for i := 0; ; i++ {
		frame, ci, err := r.ReadPacketData()
		if err == io.EOF {
			require.Zero(t, i%4, "truncated accepted pass in %s", path)
			return i / 4
		}
		require.NoError(t, err)
		index := i % 4
		require.Equal(t, physical[index].info.Timestamp.UnixNano(), ci.Timestamp.UnixNano())
		switch index {
		case 0, 1:
			require.Equal(t, physical[index].data, frame)
			require.Equal(t, physical[index].info.CaptureLength, ci.CaptureLength)
			require.Equal(t, physical[index].info.Length, ci.Length)
		case 2, 3:
			packet := gopacket.NewPacket(frame, r.LinkType(), gopacket.Default)
			tcp, ok := packet.TransportLayer().(*layers.TCP)
			require.True(t, ok)
			require.Equal(t, [][]byte{inherited, coalesced}[index-2], tcp.Payload)
		}
	}
}
