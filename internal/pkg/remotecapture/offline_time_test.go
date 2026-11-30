package remotecapture

import (
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/offline"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/packetwire"
	"github.com/endorses/lippycat/internal/pkg/types"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func remoteOfflinePacket(t *testing.T, input *data.CapturedPacket, at, high time.Time, missing bool) *data.CapturedPacket {
	t.Helper()
	packet := proto.Clone(input).(*data.CapturedPacket)
	ci := gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(packet.Data), Length: len(packet.Data), InterfaceIndex: int(packet.InterfaceIndex)}
	original := ci
	if missing {
		original.Timestamp = time.Time{}
	}
	sidecar, err := packetwire.OfflineProvenanceToProto(packetwire.OfflineProvenance{Representation: packetwire.OfflineOriginal, CaptureEpoch: "file-pass", ObservationTime: high, ObservationTimeKnown: true, Packet: offline.PacketProvenance{
		SourcePath: "same.pcapng", OriginalCapture: original, EffectiveCapture: ci, OriginalLinkType: layers.LinkType(packet.LinkType), EffectiveLinkType: layers.LinkType(packet.LinkType),
		Context: offline.CaptureContext{Format: offline.CaptureFormatPCAPNG, ByteOrder: offline.CaptureLittleEndian, LinkType: packet.LinkType, Snaplen: 65535, InterfaceID: packet.InterfaceIndex, TimestampResolutionBase: 10, TimestampResolutionExponent: 6, TimestampMissing: missing}}})
	require.NoError(t, err)
	packet.TimestampNs, packet.CaptureLength, packet.OriginalLength = packetwire.OfflineLegacyTimestamp(original.Timestamp), uint32(len(packet.Data)), uint32(len(packet.Data))
	packet.OfflineProvenance = sidecar
	return packet
}

func TestRemotePreparedDisplayPreservesNULLAndRecipeRepresentations(t *testing.T) {
	client := &Client{}
	at := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
	inner := monitoringDNSPacket(t)
	buffer := gopacket.NewSerializeBuffer()
	innerIP := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 53)}
	innerUDP := &layers.UDP{SrcPort: 53000, DstPort: 1812}
	require.NoError(t, innerUDP.SetNetworkLayerForChecksum(innerIP))
	radius := make([]byte, 20)
	radius[0], radius[1], radius[3] = 1, 7, 20 // Access-Request, identifier 7.
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}, innerIP, innerUDP, gopacket.Payload(radius)))
	inner.Data = buffer.Bytes()
	buffer = gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{}, &layers.Loopback{Family: layers.ProtocolFamilyIPv4}, gopacket.Payload(inner.Data[14:])))
	null := proto.Clone(inner).(*data.CapturedPacket)
	null.LinkType, null.Data = uint32(layers.LinkTypeNull), buffer.Bytes()
	null = remoteOfflinePacket(t, null, at, at, false)
	display, err := client.convertToPacketDisplayE(null, "hunter")
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeNull, display.LinkType)
	require.Equal(t, "192.0.2.1", display.SrcIP)
	require.Equal(t, null.Data, display.RawData)
	require.NotNil(t, display.RADIUSData)
	legacy := proto.Clone(null).(*data.CapturedPacket)
	legacy.OfflineProvenance = nil
	display, err = client.convertToPacketDisplayE(legacy, "hunter")
	require.NoError(t, err)
	require.Equal(t, layers.LinkTypeEthernet, display.LinkType, "sidecarless zero-link compatibility remains unchanged")

	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	udp := &layers.UDP{SrcPort: 12345, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer = gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4},
		ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: 777}, gopacket.Payload(inner.Data)))
	outer := proto.Clone(inner).(*data.CapturedPacket)
	outer.Data = buffer.Bytes()
	outer = remoteOfflinePacket(t, outer, at, at, false)
	outer.OfflineProvenance.Derived = true
	outer.OfflineProvenance.EffectiveCapture.CaptureLength, outer.OfflineProvenance.EffectiveCapture.OriginalLength = uint32(len(inner.Data)), uint32(len(inner.Data))
	outer.PacketViewRecipe, err = packetwire.RecipeToProto(packetview.Recipe{Version: 1, Steps: []packetview.Step{{Kind: packetview.VXLAN}}})
	require.NoError(t, err)
	original := proto.Clone(outer)
	display, err = client.convertToPacketDisplayE(outer, "hunter")
	require.NoError(t, err)
	require.Equal(t, "192.0.2.1", display.SrcIP, "analysis sees the effective inner packet")
	require.Equal(t, layers.LinkTypeEthernet, display.LinkType)
	require.Equal(t, outer.Data, display.RawData, "raw display remains the physical representation")
	require.Equal(t, len(outer.Data), display.Length)
	require.NotNil(t, display.RADIUSData, "RADIUS fallback receives effective inner dimensions, not outer capture dimensions")
	require.True(t, display.Timestamp.Equal(at))
	require.True(t, proto.Equal(original, outer))
}

func TestRemotePreparedDisplayExactTimeAndImmutableFacts(t *testing.T) {
	client := &Client{}
	for name, at := range map[string]time.Time{"go-zero": {}, "epoch": time.Unix(0, 0), "wide": time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC), "negative": time.Unix(-1000, 7)} {
		t.Run(name, func(t *testing.T) {
			for _, missing := range []bool{false, true} {
				packet := remoteOfflinePacket(t, monitoringDNSPacket(t), at, at.Add(time.Minute), missing)
				original := proto.Clone(packet)
				display, err := client.convertToPacketDisplayE(packet, "hunter")
				require.NoError(t, err)
				require.True(t, display.Timestamp.Equal(at))
				require.Equal(t, "192.0.2.1", display.SrcIP)
				require.Equal(t, packet.Data, display.RawData)
				require.True(t, proto.Equal(original, packet))
				require.Empty(t, display.CaptureCallKey, "remote file facts confer no local LI lifecycle authority")
			}
		})
	}
	legacy := monitoringDNSPacket(t)
	legacy.TimestampNs = 0
	display, err := client.convertToPacketDisplayE(legacy, "hunter")
	require.NoError(t, err)
	require.True(t, display.Timestamp.Equal(time.Unix(0, 0)), "legacy zero compatibility remains Unix epoch")
}

func TestRemotePreparedFileCallRetentionRefusesBeforeMutation(t *testing.T) {
	client := &Client{calls: make(map[string]*types.CallInfo), rtpStats: make(map[string]*rtpQualityStats)}
	first := remoteSMSPacket(1, "same-call", "pending")
	_, err := client.updateCallStateE(first, "hunter")
	require.NoError(t, err)
	pending := types.CloneSMSRecords(client.calls["same-call"].SMS)
	packet := remoteOfflinePacket(t, monitoringDNSPacket(t), time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2500, 1, 1, 0, 10, 0, 0, time.UTC), false)
	packet.Metadata = proto.Clone(first.Metadata).(*data.PacketMetadata)
	packet.Metadata.Rtp = &data.RTPMetadata{Sequence: 1}
	original := proto.Clone(packet)
	_, err = client.updateCallStateE(packet, "hunter")
	require.ErrorContains(t, err, "explicit scoped owner")
	require.ErrorContains(t, client.updateRTPQualityE(packet), "explicit scoped owner")
	require.Len(t, client.calls, 1)
	require.Empty(t, client.rtpStats)
	require.Equal(t, pending, client.calls["same-call"].SMS, "refused file high-water cannot expire live SMS retention")
	require.True(t, proto.Equal(original, packet))
	packet.OfflineProvenance.OriginalCapture.Timestamp.Nanoseconds = 1_000_000_000
	_, err = client.updateCallStateE(packet, "hunter")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "explicit scoped owner", "malformed facts fail before profile admission")
	require.Equal(t, pending, client.calls["same-call"].SMS)
	require.Empty(t, client.rtpStats)
}

func TestRemoteCheckedLegacyCallTimesRemainCompatible(t *testing.T) {
	handler := &MockEventHandler{}
	client := &Client{calls: make(map[string]*types.CallInfo), handler: handler}
	invite := &data.CapturedPacket{Metadata: &data.PacketMetadata{Sip: &data.SIPMetadata{CallId: "legacy", Method: "INVITE"}}}
	_, err := client.updateCallStateE(invite, "hunter")
	require.NoError(t, err)
	bye := proto.Clone(invite).(*data.CapturedPacket)
	bye.TimestampNs = time.Unix(10, 0).UnixNano()
	bye.Metadata.Sip.Method = "BYE"
	ended, err := client.updateCallStateE(bye, "hunter")
	require.NoError(t, err)
	require.True(t, ended)
	client.maybeNotifyCallUpdates(true)
	require.True(t, client.calls["legacy"].StartTime.Equal(time.Unix(0, 0)))
	require.True(t, client.calls["legacy"].EndTime.Equal(time.Unix(10, 0)))
	require.Equal(t, 10*time.Second, client.calls["legacy"].Duration)
}

func TestRemotePreparedMalformedTimeRefusesWithoutFallback(t *testing.T) {
	client := &Client{}
	packet := remoteOfflinePacket(t, monitoringDNSPacket(t), time.Unix(10, 0), time.Unix(10, 0), false)
	packet.OfflineProvenance.EffectiveCapture.Timestamp.Nanoseconds = 1_000_000_000
	_, err := client.convertToPacketDisplayE(packet, "hunter")
	require.Error(t, err)
	_, err = remoteSMSE(packet, nil)
	require.Error(t, err)
	analysis, _ := newMonitoringAnalysis(t)
	batch := &data.PacketBatch{Packets: []*data.CapturedPacket{packet}, MonitorEventAnalysis: data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_CLIENT_REQUIRED}
	require.Error(t, analysis.observePrepared(batch))
}

func TestRemotePreparedPacketEventsPreserveExactFileFacts(t *testing.T) {
	for name, at := range map[string]time.Time{"go-zero": {}, "wide": time.Date(2500, 1, 1, 0, 0, 0, 7, time.UTC)} {
		t.Run(name, func(t *testing.T) {
			analysis, handler := newMonitoringAnalysis(t)
			packet := remoteOfflinePacket(t, monitoringDNSPacket(t), at, at, false)
			packet.OfflineProvenance.Derived = true
			packet.OfflineProvenance.Representation = uint32(packetwire.OfflineDerivedRepresentative)
			packet.OfflineProvenance.Context.InterfaceId = 2
			packet.OfflineProvenance.OriginalCapture.InterfaceIndex = 2
			packet.OfflineProvenance.EffectiveCapture.InterfaceIndex = 7
			packet.InterfaceIndex = 7
			batch := &data.PacketBatch{HunterId: "hunter", ProducerSessionId: "session", CaptureEpoch: "transport", Packets: []*data.CapturedPacket{packet}, MonitorEventAnalysis: data.MonitorEventAnalysis_MONITOR_EVENT_ANALYSIS_CLIENT_REQUIRED}
			require.NoError(t, analysis.observe(batch))
			flushMonitoringAnalysis(t, analysis)
			var observed *events.DNSEvent
			for _, delivered := range handler.EventBatches {
				for _, event := range delivered.Events {
					if dns, ok := event.(events.DNSEvent); ok {
						copy := dns
						observed = &copy
					}
				}
			}
			require.NotNil(t, observed)
			envelope := observed.Envelope()
			require.True(t, envelope.Timestamp.Equal(at))
			require.Equal(t, "same.pcapng", envelope.Provenance.InputFile)
			require.EqualValues(t, 2, envelope.Provenance.InterfaceIndex)
			require.Equal(t, "file-pass", envelope.Provenance.ObservationScope.CaptureEpoch())
			index, known := envelope.Provenance.ObservationScope.FileArgumentIndex()
			require.True(t, known)
			require.Zero(t, index)
		})
	}
}
