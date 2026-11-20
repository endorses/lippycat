//go:build tap || all

package tap

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/email"
	"github.com/endorses/lippycat/internal/pkg/processor"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func tapMailVXLANOriginal(t *testing.T, info capture.PacketInfo, vni uint32) capture.PacketInfo {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 7}, DstMAC: net.HardwareAddr{0, 1, 2, 3, 4, 8}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: vni}, gopacket.Payload(info.Packet.Data())))
	packet := gopacket.NewPacket(append([]byte(nil), buffer.Bytes()...), layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureInfo = info.Packet.Metadata().CaptureInfo
	packet.Metadata().CaptureLength, packet.Metadata().Length = len(buffer.Bytes()), len(buffer.Bytes())
	info.Packet = packet
	return info
}

func TestTapNativeMailCheckedPathsCannotCompleteEachOther(t *testing.T) {
	for _, protocol := range []string{"smtp", "pop3", "imap"} {
		for _, separate := range []bool{false, true} {
			name := protocol + "/same path"
			if separate {
				name = protocol + "/different VNI"
			}
			t.Run(name, func(t *testing.T) {
				tapNativeTLSSettings(t, "allow")
				dir := t.TempDir()
				input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
				port := map[string]uint16{"smtp": 2025, "pop3": 2110, "imap": 2143}[protocol]
				originals, selected := tapEmailExchange(t, protocol, port, "selected message")
				cut := 7
				if protocol == "smtp" {
					cut = 5
				}
				for i := range originals {
					vni := uint32(7)
					if separate && i >= cut {
						vni = 8
					}
					originals[i] = tapMailVXLANOriginal(t, originals[i], vni)
				}
				tapEmailWriteInput(t, input, originals)
				config := processor.Config{ProcessorID: "mail-path-tap", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, GracefulShutdownTimeout: time.Second}
				runtime := tapEmailTestRuntime(t, config, input, 2)
				effective := tapNativeEmailConfig(protocol, port, email.ContentFilterConfig{SubjectPatterns: []string{"selected*"}})
				var cores []*email.EmailPacketProcessor
				runtime.capturePass = tapEmailObservedPass(runtime, effective, func(capture.PacketInfo) {}, &cores, nil)
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				require.NoError(t, runtime.runWithContext(ctx, "native mail VXLAN fixture", config))
				require.NoError(t, ctx.Err())
				if separate {
					selected = nil
				}
				assertTapEmailOutput(t, output, originals, selected, 2)
				assertTapEmailCustodyReleased(t, runtime, cores)
			})
		}
	}
}

func TestTapNativeMailSimultaneousCheckedPathsRemainIndependent(t *testing.T) {
	for _, protocol := range []string{"smtp", "pop3", "imap"} {
		t.Run(protocol, func(t *testing.T) {
			tapNativeTLSSettings(t, "allow")
			dir := t.TempDir()
			input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
			port := map[string]uint16{"smtp": 2025, "pop3": 2110, "imap": 2143}[protocol]
			base, selected := tapEmailExchange(t, protocol, port, "selected message")
			var originals []capture.PacketInfo
			var want []int
			for i, original := range base {
				for _, vni := range []uint32{7, 8} {
					for _, index := range selected {
						if index == i {
							want = append(want, len(originals))
						}
					}
					originals = append(originals, tapMailVXLANOriginal(t, original, vni))
				}
			}
			tapEmailWriteInput(t, input, originals)
			config := processor.Config{ProcessorID: "mail-parallel-path-tap", ListenAddr: "127.0.0.1:0", FilterFile: filepath.Join(dir, "managed", "filters.yaml"), WriteFile: output, GracefulShutdownTimeout: time.Second}
			runtime := tapEmailTestRuntime(t, config, input, 2)
			var cores []*email.EmailPacketProcessor
			effective := tapNativeEmailConfig(protocol, port, email.ContentFilterConfig{SubjectPatterns: []string{"selected*"}})
			runtime.capturePass = tapEmailObservedPass(runtime, effective, func(capture.PacketInfo) {}, &cores, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			require.NoError(t, runtime.runWithContext(ctx, "native mail interleaved VXLAN fixture", config))
			require.NoError(t, ctx.Err())
			assertTapEmailOutput(t, output, originals, want, 2)
			assertTapEmailCustodyReleased(t, runtime, cores)
		})
	}
}
