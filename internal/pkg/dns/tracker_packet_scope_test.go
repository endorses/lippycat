package dns

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"github.com/stretchr/testify/require"
)

func dnsPacketVLAN(packet gopacket.Packet, id uint16) gopacket.Packet {
	raw := append([]byte(nil), packet.Data()[:12]...)
	raw = binary.BigEndian.AppendUint16(raw, 0x8100)
	raw = binary.BigEndian.AppendUint16(raw, id)
	raw = append(raw, packet.Data()[12:]...)
	result := gopacket.NewPacket(raw, layers.LinkTypeEthernet, gopacket.Default)
	result.Metadata().CaptureInfo = packet.Metadata().CaptureInfo
	result.Metadata().CaptureLength = len(raw)
	result.Metadata().Length = len(raw)
	return result
}
func queryKnownEmptyScope(t *testing.T) observationscope.Scope {
	t.Helper()
	scope, err := observationscope.New(observationscope.Facts{NodeID: "edge", InterfaceName: "physical", CaptureEpoch: "capture", EncapsulationKnown: true})
	require.NoError(t, err)
	return scope
}
func TestQueryTrackerCheckedVLANIndependentOfKnownEmptySource(t *testing.T) {
	for _, tcp := range []bool{false, true} {
		t.Run(map[bool]string{false: "UDP", true: "TCP"}[tcp], func(t *testing.T) {
			tracker := trackerFixture(t, TrackerConfig{})
			scope := queryKnownEmptyScope(t)
			at := time.Unix(1000, 0)
			if tcp {
				for _, vlan := range []uint16{1, 2} {
					tracker.ObserveTCP(scope, dnsPacketVLAN(nativeDNSPacket(t, false, 100, true, nil, at), vlan), nil)
					tracker.ObserveTCP(scope, dnsPacketVLAN(nativeDNSPacket(t, true, 900, true, nil, at), vlan), nil)
				}
			}
			query, qm := trackerPacket(t, false, tcp, 42000, []string{"native.test"}, at)
			response, rm := trackerPacket(t, true, tcp, 42000, []string{"native.test"}, at.Add(time.Millisecond))
			if tcp {
				query = nativeDNSPacket(t, false, 101, false, query.TransportLayer().LayerPayload(), at)
				response = nativeDNSPacket(t, true, 901, false, response.TransportLayer().LayerPayload(), at.Add(time.Millisecond))
			}
			require.False(t, tracker.ObserveCapturePacket(scope, dnsPacketVLAN(query, 1), qm))
			require.False(t, tracker.ObserveCapturePacket(scope, dnsPacketVLAN(response, 2), rm))
			require.False(t, rm.CorrelatedQuery)
			require.True(t, tracker.ObserveCapturePacket(scope, dnsPacketVLAN(response, 1), rm))
			require.True(t, rm.CorrelatedQuery)
			tracker.Stop()
			require.Zero(t, tracker.Stats().RetainedBytes)
		})
	}
}
func TestNativeDNSTCPSplitCannotBorrowSiblingVLANBytes(t *testing.T) {
	tracker := trackerFixture(t, TrackerConfig{})
	scope := queryKnownEmptyScope(t)
	at := time.Unix(1000, 0)
	for _, vlan := range []uint16{1, 2} {
		tracker.ObserveTCP(scope, dnsPacketVLAN(nativeDNSPacket(t, false, 100, true, nil, at), vlan), nil)
	}
	frame := nativeDNSFrame(t, false, 42)
	cut := len(frame) / 2
	require.Zero(t, tracker.ObserveTCP(scope, dnsPacketVLAN(nativeDNSPacket(t, false, 101, false, frame[:cut], at), 1), nil))
	require.Zero(t, tracker.ObserveTCP(scope, dnsPacketVLAN(nativeDNSPacket(t, false, 101+uint32(cut), false, frame[cut:], at), 2), nil))
	require.Equal(t, 1, tracker.ObserveTCP(scope, dnsPacketVLAN(nativeDNSPacket(t, false, 101+uint32(cut), false, frame[cut:], at), 1), nil))
	require.Equal(t, 1, tracker.ObserveTCP(scope, dnsPacketVLAN(nativeDNSPacket(t, false, 101, false, frame[:cut], at), 2), nil))
	tracker.Stop()
	require.Zero(t, tracker.Stats().RetainedBytes)
}
func normalizeDNSOwnedVXLAN(t *testing.T, packet gopacket.Packet, vni uint32) gopacket.Packet {
	t.Helper()
	ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buffer := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: vni}, gopacket.Payload(packet.Data())))
	path := filepath.Join(t.TempDir(), "tunnel.pcap")
	file, err := os.Create(path)
	require.NoError(t, err)
	writer := pcapgo.NewWriterNanos(file)
	require.NoError(t, writer.WriteFileHeader(65535, layers.LinkTypeEthernet))
	info := packet.Metadata().CaptureInfo
	info.Length = len(buffer.Bytes())
	info.CaptureLength = info.Length
	require.NoError(t, writer.WritePacket(info, buffer.Bytes()))
	require.NoError(t, file.Close())
	var result gopacket.Packet
	require.NoError(t, capture.RunOfflineSourceOrderStream(context.Background(), []string{path}, "", capture.CaptureOptions{}, func(_ context.Context, input <-chan capture.PacketInfo) error {
		for info := range input {
			result = info.Packet
		}
		return nil
	}))
	require.NotNil(t, result)
	return result
}
func TestQueryTrackerOwnedTunnelPrefixCannotBorrowResponse(t *testing.T) {
	tracker := trackerFixture(t, TrackerConfig{})
	scope := queryKnownEmptyScope(t)
	at := time.Unix(1000, 0)
	q, qm := trackerPacket(t, false, false, 42000, []string{"selected.test"}, at)
	r, rm := trackerPacket(t, true, false, 42000, []string{"selected.test"}, at.Add(time.Millisecond))
	q.Metadata().CaptureLength = len(q.Data())
	q.Metadata().Length = len(q.Data())
	r.Metadata().CaptureLength = len(r.Data())
	r.Metadata().Length = len(r.Data())
	query := normalizeDNSOwnedVXLAN(t, q, 1)
	other := normalizeDNSOwnedVXLAN(t, r, 2)
	matching := normalizeDNSOwnedVXLAN(t, r, 1)
	for _, packet := range []gopacket.Packet{query, other, matching} {
		capture.StampObservationScope(packet, scope)
	}
	require.False(t, tracker.ObserveCapturePacket(scope, query, qm))
	require.False(t, tracker.ObserveCapturePacket(scope, other, rm))
	require.True(t, tracker.ObserveCapturePacket(scope, matching, rm))
	require.Equal(t, scope, capture.PacketObservationScope(query))
	tracker.Stop()
	require.Zero(t, tracker.Stats().RetainedBytes)
}

func TestQueryTrackerExpiresBeforeLargerNamespaceWorkspaceAdmission(t *testing.T) {
	tracker := trackerFixture(t, TrackerConfig{MaxBytes: 8000, MaxAge: time.Second})
	at := time.Unix(1000, 0)
	small := trackerScope(t, "edge", "eth0")
	for i := 0; i < 100; i++ {
		packet, metadata := trackerPacket(t, false, false, uint16(42000+i), []string{"selected.test"}, at)
		tracker.ObservePacket(small, packet, metadata)
		if tracker.Stats().Correlation.CapacityRefused > 0 {
			break
		}
	}
	require.Greater(t, tracker.Stats().Correlation.Pending, 1)
	facts := small.Facts()
	// Use a valid, immutable large identity; its namespace workspace cannot fit
	// alongside the old full pool, but all old requests expire at this deadline.
	facts.NodeID = strings.Repeat("n", 800)
	large, err := observationscope.New(facts)
	require.NoError(t, err)
	packet, metadata := trackerPacket(t, false, false, 43000, []string{"selected.test"}, at.Add(time.Second))
	tracker.ObservePacket(large, packet, metadata)
	require.Equal(t, 1, tracker.Stats().Correlation.Pending)
	tracker.Stop()
	require.Zero(t, tracker.Stats().RetainedBytes)
}
