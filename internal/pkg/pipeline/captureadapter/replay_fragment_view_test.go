package captureadapter

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/capture/pcaptypes"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	processorpcap "github.com/endorses/lippycat/internal/pkg/processor/pcap"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func TestTunneledFragmentReplayPreservesDerivedBytesThroughLocatorAndPCAP(t *testing.T) {
	innerIP := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, Id: 61, FragOffset: 1, Flags: layers.IPv4MoreFragments, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	inner := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	require.NoError(t, gopacket.SerializeLayers(inner, opts, &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}, innerIP, gopacket.Payload(bytes.Repeat([]byte{0xa1}, 32))))
	outerIP := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(outerIP))
	outer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(outer, opts, outerIP, udp, &layers.VXLAN{ValidIDFlag: true, VNI: 37}, gopacket.Payload(inner.Bytes())))
	path := filepath.Join(t.TempDir(), "outer.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(f)
	require.NoError(t, w.WriteFileHeader(65535, layers.LinkTypeRaw))
	at := time.Unix(123, 456)
	require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: at, Length: len(outer.Bytes()), CaptureLength: len(outer.Bytes())}, outer.Bytes()))
	require.NoError(t, f.Close())

	// The finite reader produces the bytes the receiving processor writes.
	var infos []capture.PacketInfo
	err = capture.RunOfflineSourceOrderStream(t.Context(), []string{path}, "", capture.CaptureOptions{SourceNodeID: "edge"}, func(_ context.Context, ps <-chan capture.PacketInfo) error {
		for info := range ps {
			infos = append(infos, info)
		}
		return nil
	})
	require.NoError(t, err)
	require.Len(t, infos, 1)
	info := infos[0]
	env := FromPacketInfo(info, pipeline.SourcePCAPReplay)
	wire, err := grpcadapter.ToCapturedPacketWithOfflineProvenance(env)
	require.NoError(t, err)
	require.Equal(t, inner.Bytes(), wire.Data)
	require.Nil(t, wire.PacketViewRecipe)
	require.EqualValues(t, packetwire.OfflineDerivedRepresentative, wire.OfflineProvenance.Representation)
	require.EqualValues(t, layers.LinkTypeRaw, wire.OfflineProvenance.OriginalLinkType)
	require.EqualValues(t, len(outer.Bytes()), wire.OfflineProvenance.OriginalCapture.CaptureLength)
	require.EqualValues(t, layers.LinkTypeEthernet, wire.LinkType)
	_, err = packetwire.PacketOriginalCaptureTime(wire)
	require.Error(t, err)
	output := filepath.Join(t.TempDir(), "represented.pcap")
	sink, err := processorpcap.NewWriter(output)
	require.NoError(t, err)
	sink.Start(t.Context())
	defer sink.Stop()
	require.True(t, sink.QueuePackets([]*data.CapturedPacket{wire}))
	require.NoError(t, sink.Flush(t.Context()))
	f, err = os.Open(output)
	require.NoError(t, err)
	defer func() { require.NoError(t, f.Close()) }()
	r, err := pcapgo.NewReader(f)
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, r.LinkType())
	stored, ci, err := r.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, inner.Bytes(), stored)
	require.Equal(t, len(inner.Bytes()), ci.Length)
	require.True(t, ci.Timestamp.Equal(at))
	_, _, err = r.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)

	// Indexed replay must reread the inner bytes from derived backing, even
	// when the original device remains available.
	storage, err := offline.NewStorage(offline.ResourceLimits{Directory: t.TempDir(), DiskBytes: 1 << 20, CacheBytes: 1 << 20, MaxRecordBytes: 64 << 10, MaxSources: 64})
	require.NoError(t, err)
	defer func() { require.NoError(t, storage.Close()) }()
	stream, err := capture.PrepareOfflineLocatorStream(t.Context(), []pcaptypes.PcapInterface{pcaptypes.CreateOfflinePathInterface(path)}, "", storage, nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, stream.Close()) }()
	backings := stream.Backings()
	var count int
	err = stream.ReplayPackets(t.Context(), func(ctx context.Context, packet capture.PacketInfo) error {
		count++
		require.True(t, packet.Provenance.Derived)
		require.Equal(t, inner.Bytes(), packet.Packet.Data())
		require.Zero(t, packet.Provenance.OriginalLocator)
		lease, err := backings.Read(ctx, packet.Provenance.Locator)
		require.NoError(t, err)
		require.Equal(t, inner.Bytes(), lease.Bytes)
		return lease.Close()
	})
	require.NoError(t, err)
	require.Equal(t, 1, count)
}
