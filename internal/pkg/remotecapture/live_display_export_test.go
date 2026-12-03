package remotecapture

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pcap"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestRemoteLiveOriginalDisplayAndExport(t *testing.T) {
	inner := monitoringDNSPacket(t)
	outerIP := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	outerUDP := &layers.UDP{SrcPort: 12345, DstPort: 4789}
	require.NoError(t, outerUDP.SetNetworkLayerForChecksum(outerIP))
	outer := gopacket.NewSerializeBuffer()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	require.NoError(t, gopacket.SerializeLayers(outer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, outerIP, outerUDP, &layers.VXLAN{ValidIDFlag: true, VNI: 777}, gopacket.Payload(inner.Data)))

	at := time.Unix(1_700_000_000, 123456789).UTC()
	original := &data.PacketViewRecipe{Version: packetview.Version}
	vxlan, err := packetwire.RecipeToProto(packetview.Recipe{Version: packetview.Version, Steps: []packetview.Step{{Kind: packetview.VXLAN}}})
	require.NoError(t, err)
	for _, tc := range []struct {
		name           string
		link, wantLink layers.LinkType
		raw            []byte
		recipe         *data.PacketViewRecipe
	}{
		{"loopback", layers.LinkTypeNull, layers.LinkTypeNull, append([]byte{2, 0, 0, 0}, inner.Data[14:]...), original},
		{"VXLAN", layers.LinkTypeEthernet, layers.LinkTypeEthernet, outer.Bytes(), vxlan},
		{"legacy unspecified", 0, layers.LinkTypeEthernet, inner.Data, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server, handler := offlineMonitoringSubscription(t)
			require.NoError(t, client.StreamPacketsWithFilter([]string{"edge"}))
			select {
			case request := <-server.requests:
				require.Equal(t, uint32(packetwire.OriginalPacketViewProfile), request.PacketViewProfile)
			case <-time.After(5 * time.Second):
				t.Fatal("monitor subscription did not reach server")
			}
			packet := &data.CapturedPacket{Data: tc.raw, LinkType: uint32(tc.link), PacketViewRecipe: tc.recipe, CaptureLength: uint32(len(tc.raw)), OriginalLength: uint32(len(tc.raw) + 9), TimestampNs: at.UnixNano(), InterfaceName: "capture0", InterfaceIndex: 7}
			server.messages <- &data.PacketBatch{HunterId: "edge", Packets: []*data.CapturedPacket{packet}}
			rows := receiveOfflineDisplay(t, handler)
			require.Len(t, rows, 1)
			row := rows[0]
			require.Equal(t, tc.wantLink, row.LinkType)
			require.Equal(t, "192.0.2.1", row.SrcIP)
			require.Equal(t, "192.0.2.53", row.DstIP)
			require.Equal(t, "edge", row.NodeID)
			require.Equal(t, "capture0", row.Interface)
			require.Nil(t, row.FileFacts)
			if tc.recipe != nil {
				require.NotNil(t, row.Original)
				require.Equal(t, 7, row.Original.CaptureInfo().InterfaceIndex)
				require.NotNil(t, row.ViewRecipe)
				gotRecipe, err := packetwire.RecipeToProto(*row.ViewRecipe)
				require.NoError(t, err)
				require.True(t, proto.Equal(tc.recipe, gotRecipe))
			} else {
				require.Nil(t, row.Original)
				require.Nil(t, row.ViewRecipe)
			}
			require.Equal(t, tc.raw, row.RawData)
			require.True(t, row.Timestamp.Equal(at))
			require.EqualValues(t, packet.OriginalLength, row.Length)

			path := filepath.Join(t.TempDir(), "received.pcap")
			writer, err := pcap.NewOneShotWriter(pcap.Config{FilePath: path, LinkType: pcap.PacketDisplayLinkType(row), LinkTypeKnown: row.Original != nil || row.LinkType != 0})
			require.NoError(t, err)
			require.NoError(t, writer.WritePacket(row))
			require.NoError(t, writer.Close())
			file, err := os.Open(path)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, file.Close()) })
			reader, err := pcapgo.NewReader(file)
			require.NoError(t, err)
			require.Equal(t, tc.wantLink, reader.LinkType())
			raw, ci, err := reader.ReadPacketData()
			require.NoError(t, err)
			require.Equal(t, tc.raw, raw)
			require.Equal(t, at, ci.Timestamp)
			require.EqualValues(t, packet.CaptureLength, ci.CaptureLength)
			require.EqualValues(t, packet.OriginalLength, ci.Length)
			_, _, err = reader.ReadPacketData()
			require.ErrorIs(t, err, io.EOF)
		})
	}

	t.Run("opaque view", func(t *testing.T) {
		packet := &data.CapturedPacket{Data: outer.Bytes(), LinkType: uint32(layers.LinkTypeEthernet), CaptureLength: uint32(len(outer.Bytes())), OriginalLength: uint32(len(outer.Bytes())), PacketViewRecipe: original,
			Metadata: &data.PacketMetadata{Protocol: "DNS", SrcIp: "192.0.2.1", Dns: &data.DNSMetadata{}}}
		display, err := (&Client{}).convertToPacketDisplayE(packet, "edge")
		require.NoError(t, err)
		require.NotNil(t, display.Original)
		require.Equal(t, "198.51.100.1", display.SrcIP)
		require.Nil(t, display.DNSData)
	})
	t.Run("invalid originals", func(t *testing.T) {
		for _, change := range []func(*data.CapturedPacket){
			func(p *data.CapturedPacket) { p.CaptureLength-- },
			func(p *data.CapturedPacket) { p.PacketViewRecipe = &data.PacketViewRecipe{Version: 99} },
			func(p *data.CapturedPacket) { p.PacketViewRecipe = vxlan },
		} {
			packet := proto.Clone(inner).(*data.CapturedPacket)
			packet.PacketViewRecipe = original
			change(packet)
			display, err := (&Client{}).convertToPacketDisplayE(packet, "edge")
			require.Error(t, err)
			require.Nil(t, display.Original)
			require.Empty(t, display.RawData)
		}
	})
}
