package captureadapter

import (
	"bytes"
	"context"
	"encoding/binary"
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

func TestTunneledIPv4FragmentReplayPreservesOriginalThroughWireLocatorAndPCAP(t *testing.T) {
	innerIP := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, Id: 61, FragOffset: 1, Flags: layers.IPv4MoreFragments, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	inner := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	require.NoError(t, gopacket.SerializeLayers(inner, opts, &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}, innerIP, gopacket.Payload(bytes.Repeat([]byte{0xa1}, 32))))
	outerIP := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(outerIP))
	outer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(outer, opts, outerIP, udp, &layers.VXLAN{ValidIDFlag: true, VNI: 37}, gopacket.Payload(inner.Bytes())))
	const vxlan = data.PacketViewStep_VXLAN_EXTRACT
	t.Run("single VXLAN", func(t *testing.T) {
		checkFragmentReplay(t, outer.Bytes(), layers.LinkTypeRaw, inner.Bytes(), layers.LinkTypeEthernet, packetwire.OfflineOriginal, capture.OfflineESPConfig{}, vxlan)
	})
	t.Run("nested VXLAN", func(t *testing.T) {
		eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
		frame := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(frame, opts, eth, gopacket.Payload(outer.Bytes())))
		raw := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(raw, opts, outerIP, udp, &layers.VXLAN{ValidIDFlag: true, VNI: 81}, gopacket.Payload(frame.Bytes())))
		checkFragmentReplay(t, raw.Bytes(), layers.LinkTypeRaw, inner.Bytes(), layers.LinkTypeEthernet, packetwire.OfflineOriginal, capture.OfflineESPConfig{}, vxlan, vxlan)
	})
	t.Run("ESP then VXLAN", func(t *testing.T) {
		transport := gopacket.NewPacket(outer.Bytes(), layers.LinkTypeRaw, gopacket.Default).TransportLayer().(*layers.UDP)
		esp := binary.BigEndian.AppendUint32(nil, 42)
		esp = binary.BigEndian.AppendUint32(esp, 1)
		esp = append(esp, transport.Contents...)
		esp = append(esp, transport.Payload...)
		esp = append(esp, 1, 2, 2, byte(layers.IPProtocolUDP))
		esp = append(esp, make([]byte, 12)...)
		ip := &layers.IPv6{Version: 6, NextHeader: layers.IPProtocolESP, HopLimit: 64, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
		raw := gopacket.NewSerializeBuffer()
		outerEth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv6}
		require.NoError(t, gopacket.SerializeLayers(raw, opts, outerEth, ip, gopacket.Payload(esp)))
		checkFragmentReplay(t, raw.Bytes(), layers.LinkTypeEthernet, inner.Bytes(), layers.LinkTypeEthernet, packetwire.OfflineOriginal, capture.OfflineESPConfig{Enabled: true, Explicit: true, ICVSize: 12}, data.PacketViewStep_ESP_NULL_REWRITE, vxlan)
	})
}

func TestFragmentedESPReplayPreservesRepresentativeThroughWireLocatorAndPCAP(t *testing.T) {
	// Build the same recoverable first fragment and the expected UDP analysis
	// packet independently. The physical fragment has both fragment and ESP headers.
	udp := make([]byte, 8)
	binary.BigEndian.PutUint16(udp, 5060)
	binary.BigEndian.PutUint16(udp[2:], 5090)
	udp = append(udp, []byte("INVITE sip:recipient@example.test SIP/2.0\r\nContent-Length: 0\r\n\r\n")...)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	eth := binary.BigEndian.AppendUint16(make([]byte, 12), uint16(layers.EthernetTypeIPv6))
	ip := make([]byte, 40)
	ip[0], ip[6], ip[7] = 0x60, byte(layers.IPProtocolUDP), 64
	copy(ip[8:24], net.ParseIP("2001:db8::1").To16())
	copy(ip[24:40], net.ParseIP("2001:db8::2").To16())
	binary.BigEndian.PutUint16(ip[4:], uint16(len(udp)))
	analysis := bytes.Join([][]byte{eth, ip, udp}, nil)
	ip[6] = byte(layers.IPProtocolIPv6Fragment)
	binary.BigEndian.PutUint16(ip[4:], uint16(16+len(udp)))
	frag := []byte{byte(layers.IPProtocolESP), 0, 0, 1, 0, 0, 0, 42}
	esp := []byte{0, 0x72, 0x13, 0xff, 0, 0, 0, 1}
	physical := bytes.Join([][]byte{eth, ip, frag, esp, udp}, nil)
	checkFragmentReplay(t, physical, layers.LinkTypeEthernet, analysis, layers.LinkTypeEthernet, packetwire.OfflineDerivedRepresentative, capture.OfflineESPConfig{Enabled: true, ICVSize: 12})
}

func checkFragmentReplay(t *testing.T, physical []byte, physicalLink layers.LinkType, analysis []byte, analysisLink layers.LinkType, representation packetwire.OfflineRepresentation, cfg capture.OfflineESPConfig, steps ...data.PacketViewStep_Kind) {
	t.Helper()
	ctx := capture.WithOfflineESPConfig(t.Context(), cfg)
	path := filepath.Join(t.TempDir(), "outer.pcap")
	f, err := os.Create(path)
	require.NoError(t, err)
	w := pcapgo.NewWriterNanos(f)
	require.NoError(t, w.WriteFileHeader(65535, physicalLink))
	at := time.Unix(123, 456)
	require.NoError(t, w.WritePacket(gopacket.CaptureInfo{Timestamp: at, Length: len(physical), CaptureLength: len(physical)}, physical))
	require.NoError(t, f.Close())

	// The finite reader produces the bytes the receiving processor writes.
	var infos []capture.PacketInfo
	err = capture.RunOfflineSourceOrderStream(ctx, []string{path}, "", capture.CaptureOptions{SourceNodeID: "edge", ReassembleIPFragments: true, ESPConfig: &cfg}, func(_ context.Context, ps <-chan capture.PacketInfo) error {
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
	require.Equal(t, analysis, info.Packet.Data())
	require.Equal(t, analysisLink, info.LinkType)
	require.True(t, wire.OfflineProvenance.Derived)
	require.EqualValues(t, representation, wire.OfflineProvenance.Representation)
	require.EqualValues(t, physicalLink, wire.OfflineProvenance.OriginalLinkType)
	require.EqualValues(t, len(physical), wire.OfflineProvenance.OriginalCapture.CaptureLength)
	require.EqualValues(t, analysisLink, wire.OfflineProvenance.EffectiveLinkType)
	require.EqualValues(t, len(analysis), wire.OfflineProvenance.EffectiveCapture.CaptureLength)
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{wire}}
	require.NoError(t, packetwire.ValidateBatchRepresentations(batch, packetwire.OriginalPacketViewProfile, packetwire.OfflineProvenanceVersion))
	require.ErrorIs(t, packetwire.ValidateBatchRepresentations(batch, 0, packetwire.OfflineProvenanceVersion), packetwire.ErrPacketViewUnsupported)
	received, err := grpcadapter.FromCapturedPacketWithOfflineProvenance(wire, pipeline.SourceProvenance{Kind: pipeline.SourceGRPC})
	require.NoError(t, err)
	require.Equal(t, analysis, received.Packet().Data())
	require.Equal(t, analysisLink, received.LinkType)
	storedBytes, storedLink := analysis, analysisLink
	physicalTime, timeErr := packetwire.PacketOriginalCaptureTime(wire)
	if representation == packetwire.OfflineOriginal {
		storedBytes, storedLink = physical, physicalLink
		require.NotNil(t, received.Original)
		require.Equal(t, physical, received.Original.Data())
		require.NotNil(t, info.OriginalRecord())
		require.Equal(t, physical, info.OriginalRecord().Data())
		require.EqualValues(t, 1, wire.PacketViewRecipe.GetVersion())
		require.Len(t, wire.PacketViewRecipe.Steps, len(steps))
		for i, step := range wire.PacketViewRecipe.Steps {
			require.Equal(t, steps[i], step.Kind)
		}
		require.NoError(t, timeErr)
		require.True(t, at.Equal(physicalTime))
		ordinary, err := grpcadapter.ToCapturedPacket(env)
		require.NoError(t, err)
		require.Equal(t, physical, ordinary.Data)
		ordinaryBatch := &data.PacketBatch{Packets: []*data.CapturedPacket{ordinary}}
		require.NoError(t, packetwire.ValidateBatchPacketViews(ordinaryBatch, packetwire.OriginalPacketViewProfile))
		require.ErrorIs(t, packetwire.ValidateBatchPacketViews(ordinaryBatch, 0), packetwire.ErrPacketViewUnsupported)
	} else {
		require.Nil(t, info.OriginalRecord())
		require.Nil(t, received.Original)
		require.Nil(t, wire.PacketViewRecipe)
		require.Error(t, timeErr)
	}
	require.Equal(t, storedBytes, wire.Data)
	require.EqualValues(t, storedLink, wire.LinkType)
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
	require.Equal(t, storedLink, r.LinkType())
	stored, ci, err := r.ReadPacketData()
	require.NoError(t, err)
	require.Equal(t, storedBytes, stored)
	require.Equal(t, len(storedBytes), ci.Length)
	require.Equal(t, len(storedBytes), ci.CaptureLength)
	require.True(t, ci.Timestamp.Equal(at))
	_, _, err = r.ReadPacketData()
	require.ErrorIs(t, err, io.EOF)

	// Indexed replay reads the analysis bytes from the derived backing. Only an
	// original-bearing observation exposes a second locator for physical bytes.
	storage, err := offline.NewStorage(offline.ResourceLimits{Directory: t.TempDir(), DiskBytes: 1 << 20, CacheBytes: 1 << 20, MaxRecordBytes: 64 << 10, MaxSources: 64})
	require.NoError(t, err)
	defer func() { require.NoError(t, storage.Close()) }()
	stream, err := capture.PrepareOfflineLocatorStream(ctx, []pcaptypes.PcapInterface{pcaptypes.CreateOfflinePathInterface(path)}, "", storage, nil)
	require.NoError(t, err)
	defer func() { require.NoError(t, stream.Close()) }()
	backings := stream.Backings()
	var count int
	err = stream.ReplayPackets(t.Context(), func(ctx context.Context, packet capture.PacketInfo) error {
		count++
		require.True(t, packet.Provenance.Derived)
		require.Equal(t, analysis, packet.Packet.Data())
		if representation == packetwire.OfflineOriginal {
			require.NotNil(t, packet.OriginalRecord())
			require.Equal(t, physical, packet.OriginalRecord().Data())
			require.NotZero(t, packet.Provenance.OriginalLocator)
			require.NotEqual(t, packet.Provenance.Locator, packet.Provenance.OriginalLocator)
			raw, err := backings.Read(ctx, packet.Provenance.OriginalLocator)
			require.NoError(t, err)
			require.Equal(t, physical, raw.Bytes)
			require.NoError(t, raw.Close())
		} else {
			require.Nil(t, packet.OriginalRecord())
			require.Zero(t, packet.Provenance.OriginalLocator)
		}
		lease, err := backings.Read(ctx, packet.Provenance.Locator)
		require.NoError(t, err)
		require.Equal(t, analysis, lease.Bytes)
		return lease.Close()
	})
	require.NoError(t, err)
	require.Equal(t, 1, count)
}
