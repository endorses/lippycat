//go:build all

package processor

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	huntercapture "github.com/endorses/lippycat/internal/pkg/hunter/capture"
	"github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestFiniteHunterAndTapApplyIndependentCapturePredicates(t *testing.T) {
	var frames [][]byte
	for _, vlan := range []bool{false, true} {
		for _, tcp := range []bool{false, true} {
			ether := &layers.Ethernet{SrcMAC: []byte{0, 1, 2, 3, 4, 5}, DstMAC: []byte{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
			headers := []gopacket.SerializableLayer{ether}
			if vlan {
				ether.EthernetType = layers.EthernetTypeDot1Q
				headers = append(headers, &layers.Dot1Q{VLANIdentifier: 23, Type: layers.EthernetTypeIPv4})
			}
			ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: []byte{192, 0, 2, 1}, DstIP: []byte{192, 0, 2, 2}, Protocol: layers.IPProtocolUDP}
			var transport gopacket.SerializableLayer = &layers.UDP{SrcPort: 31000, DstPort: 31001}
			if tcp {
				ip.Protocol = layers.IPProtocolTCP
				transport = &layers.TCP{SrcPort: 31000, DstPort: 31001, SYN: true}
			}
			packet := gopacket.NewSerializeBuffer()
			headers = append(headers, ip, transport, gopacket.Payload([]byte{byte(len(frames))}))
			require.NoError(t, gopacket.SerializeLayers(packet, gopacket.SerializeOptions{FixLengths: true}, headers...))
			frames = append(frames, packet.Bytes())
		}
	}
	path := filepath.Join(t.TempDir(), "ethernet.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriter(f)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	for i, frame := range frames {
		require.NoError(t, writer.WritePacket(gopacket.CaptureInfo{Length: len(frame), CaptureLength: len(frame), Timestamp: time.Unix(100+int64(i), 0)}, frame))
	}
	require.NoError(t, f.Close())
	for _, tc := range []struct {
		name, base string
		any        []string
		want       [][]byte
	}{
		{"remote alternatives", "", []string{"vlan and udp", "tcp"}, [][]byte{frames[1], frames[2]}},
		{"local Ethernet restriction", "ip", []string{"vlan", "tcp"}, [][]byte{frames[1]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var filters []*management.Filter
			for i, pattern := range tc.any {
				filters = append(filters, &management.Filter{Id: strconv.Itoa(i), Enabled: true, Type: management.FilterType_FILTER_BPF, Pattern: pattern})
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			files := []string{path}
			m := huntercapture.New(huntercapture.Config{HunterID: "edge", OfflineFiles: files, BaseFilter: tc.base, BufferSize: 8}, t.Context())
			t.Cleanup(m.Stop)
			require.NoError(t, m.Start(filters))
			require.NoError(t, m.Completion().Wait(ctx))
			var received [][]byte
			for info := range m.GetPacketBuffer().Receive() {
				received = append(received, info.Packet.Data())
			}
			require.Equal(t, tc.want, received, "hunter capture output")

			output := filepath.Join(t.TempDir(), "selected.pcap")
			p, err := newTestProcessor(t, Config{ProcessorID: "edge", ListenAddr: "127.0.0.1:0", WriteFile: output})
			require.NoError(t, err)
			local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "edge", OfflineFiles: files, BPFFilter: tc.base, BufferSize: 8, BatchSize: 4})
			target := filtering.NewLocalTarget(filtering.LocalTargetConfig{SourceID: local.SourceID(), BaseBPF: tc.base})
			target.SetBPFUpdater(local)
			p.SetPacketSource(local)
			p.SetFilterTarget(target)
			for _, filter := range filters {
				_, err = p.filterManager.Update(filter)
				require.NoError(t, err)
			}
			require.NoError(t, p.Start(ctx))
			require.EqualValues(t, len(frames), local.Stats().PacketsCaptured)
			require.EqualValues(t, len(tc.want), p.GetStats().TotalPacketsReceived)
			file, err := os.Open(output)
			require.NoError(t, err)
			defer func() { require.NoError(t, file.Close()) }()
			reader, err := pcapgo.NewReader(file)
			require.NoError(t, err)
			var written [][]byte
			for {
				frame, _, err := reader.ReadPacketData()
				if err == io.EOF {
					break
				}
				require.NoError(t, err)
				written = append(written, frame)
			}
			require.Equal(t, tc.want, written, "native tap processor PCAP output")
		})
	}
}
