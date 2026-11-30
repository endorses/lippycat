//go:build tui || all

package tui

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestOfflinePacketViewKeepsOriginalAcrossRevisionsDetailAndExport(t *testing.T) {
	t.Run("dns", func(t *testing.T) {
		verifyOfflineVXLANExport(t, goldenDNSPacket(t), 11, true)
	})
	t.Run("ipv4-fragment", func(t *testing.T) {
		header := &layers.IPv4{
			Version: 4, TTL: 64, Id: 23, FragOffset: 3, Protocol: layers.IPProtocolUDP,
			SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2),
		}
		ethernet := &layers.Ethernet{
			EthernetType: layers.EthernetTypeIPv4,
			SrcMAC:       net.HardwareAddr{2, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{2, 0, 0, 0, 0, 2},
		}
		frame := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
		require.NoError(t, gopacket.SerializeLayers(frame, opts, ethernet, header, gopacket.Payload(bytes.Repeat([]byte{0x71}, 32))))
		verifyOfflineVXLANExport(t, frame.Bytes(), 0, false)
	})
}

func verifyOfflineVXLANExport(t *testing.T, inner []byte, extraWireBytes int, expectDNS bool) {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	udp := &layers.UDP{SrcPort: 45000, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: 42}, gopacket.Payload(inner)))
	raw := buf.Bytes()
	path := filepath.Join(t.TempDir(), "original.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(f)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 123), CaptureLength: len(raw), Length: len(raw) + extraWireBytes}
	require.NoError(t, writer.WritePacket(ci, raw))
	require.NoError(t, f.Close())
	ctx := context.Background()
	cfg := OfflineAnalysisConfig{Inputs: []string{path}, EventCapacity: 8}
	owner, completed, err := indexOfflineProgressiveDataset(ctx, testOfflineStorage(t), 701, cfg, nil, nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, owner.Close()) }()
	for _, dataset := range []offline.Dataset{owner.Dataset, completed.Dataset} {
		token := offline.Token{Dataset: 701, Revision: dataset.Revision()}
		detail, err := dataset.Detail(ctx, token, 0)
		require.NoError(t, err)
		require.Equal(t, raw, detail.Packet.RawData)
		require.Equal(t, layers.LinkTypeRaw, detail.Packet.LinkType)
		require.EqualValues(t, len(raw), detail.CapturedLength)
		require.EqualValues(t, len(raw)+extraWireBytes, detail.OriginalLength)
		require.True(t, ci.Timestamp.Equal(detail.Packet.Timestamp))
		require.NotNil(t, detail.Packet.ViewRecipe)
		require.Len(t, detail.Packet.ViewRecipe.Steps, 1)
		require.Equal(t, packetview.VXLAN, detail.Packet.ViewRecipe.Steps[0].Kind)
		view, err := packetview.Apply(detail.Packet.RawData, detail.Packet.LinkType, *detail.Packet.ViewRecipe)
		require.NoError(t, err)
		require.Equal(t, inner, view.Packet.Data())
		if expectDNS && dataset.Revision() == offline.CompletedRevision {
			require.NotNil(t, detail.Packet.DNSData)
		}
		query, err := offline.AllPackets(ctx, dataset, token)
		require.NoError(t, err)
		export := filepath.Join(t.TempDir(), "export.pcap")
		count, err := exportOfflinePCAP(ctx, export, func(ctx context.Context, visit func(offline.RawRecord) error) error {
			return offline.IterateRaw(ctx, query, visit)
		})
		require.NoError(t, err)
		require.EqualValues(t, 1, count)
		file, err := os.Open(export)
		require.NoError(t, err)
		reader, err := pcapgo.NewReader(file)
		require.NoError(t, err)
		require.Equal(t, layers.LinkTypeRaw, reader.LinkType())
		got, info, err := reader.ReadPacketData()
		require.NoError(t, err)
		require.Equal(t, raw, got)
		require.Equal(t, ci.Length, info.Length)
		require.Equal(t, ci.CaptureLength, info.CaptureLength)
		require.True(t, ci.Timestamp.Equal(info.Timestamp))
		_, _, err = reader.ReadPacketData()
		require.ErrorIs(t, err, io.EOF)
		require.NoError(t, file.Close())
		require.NoError(t, query.Close())
	}
}
