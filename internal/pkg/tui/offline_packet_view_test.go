//go:build tui || all

package tui

import (
	"context"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOfflinePacketViewKeepsOriginalAcrossRevisionsDetailAndExport(t *testing.T) {
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	udp := &layers.UDP{SrcPort: 45000, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: 42}, gopacket.Payload(goldenDNSPacket(t))))
	raw := buf.Bytes()
	path := filepath.Join(t.TempDir(), "original.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(f)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeRaw))
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 123), CaptureLength: len(raw), Length: len(raw) + 11}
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
		require.EqualValues(t, len(raw)+11, detail.OriginalLength)
		require.True(t, ci.Timestamp.Equal(detail.Packet.Timestamp))
		require.Equal(t, packetview.VXLAN, detail.Packet.ViewRecipe.Steps[0].Kind)
		if dataset.Revision() == offline.CompletedRevision {
			require.NotNil(t, detail.Packet.DNSData)
		}
		query, err := offline.AllPackets(ctx, dataset, token)
		require.NoError(t, err)
		require.NoError(t, offline.IterateRaw(ctx, query, func(record offline.RawRecord) error {
			require.Equal(t, raw, record.RawData)
			require.Equal(t, layers.LinkTypeRaw, record.LinkType)
			require.EqualValues(t, len(raw)+11, record.OriginalLength)
			return nil
		}))
		require.NoError(t, query.Close())
	}
}
