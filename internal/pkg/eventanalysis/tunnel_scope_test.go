package eventanalysis

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/data"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/events"
	"github.com/endorses/lippycat/internal/pkg/observationscope"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/pipeline"
	"github.com/endorses/lippycat/internal/pkg/pipeline/captureadapter"
	"github.com/endorses/lippycat/internal/pkg/pipeline/grpcadapter"
	"github.com/endorses/lippycat/internal/testutil/eventfixture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

// Build physical originals and replay the same typed transformations used by
// native capture and wire ingress. Tunnel identifiers never enter the immutable
// source stamp; that deliberately mirrors the capture owner's stamping order.
func tunnelScopePacket(t *testing.T, inner capture.PacketInfo, kind string, id uint32) capture.PacketInfo {
	t.Helper()
	ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	recipe := packetview.Recipe{Version: packetview.Version}
	buffer := gopacket.NewSerializeBuffer()
	if kind == "vxlan" {
		ip.Protocol = layers.IPProtocolUDP
		udp := &layers.UDP{SrcPort: 40000, DstPort: 4789}
		require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, udp, &layers.VXLAN{ValidIDFlag: true, VNI: id}, gopacket.Payload(inner.Packet.Data())))
		recipe.Steps = []packetview.Step{{Kind: packetview.VXLAN}}
	} else {
		// ESP NULL rewrites the enclosing IP header; retain its directed
		// endpoints so only SPI differs between the two observations.
		ip.Protocol = layers.IPProtocolESP
		originalIP := inner.Packet.NetworkLayer().(*layers.IPv4)
		ip.SrcIP, ip.DstIP = originalIP.SrcIP, originalIP.DstIP
		payload := make([]byte, 8)
		binary.BigEndian.PutUint32(payload, id)
		payload = append(payload, originalIP.Payload...)
		payload = append(payload, 0, byte(originalIP.Protocol))
		payload = append(payload, make([]byte, 12)...)
		require.NoError(t, gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, gopacket.Payload(payload)))
		recipe.Steps = []packetview.Step{{Kind: packetview.ESPNULL, Protocol: uint8(originalIP.Protocol), InnerLength: uint32(len(originalIP.Payload))}}
	}
	ci := gopacket.CaptureInfo{Timestamp: inner.Packet.Metadata().Timestamp, CaptureLength: len(buffer.Bytes()), Length: len(buffer.Bytes())}
	original, err := capture.NewOriginalRecord(buffer.Bytes(), layers.LinkTypeEthernet, ci, recipe)
	require.NoError(t, err)
	view, err := packetview.Apply(original.Data(), original.LinkType(), original.Recipe())
	require.NoError(t, err)
	require.Equal(t, packetview.Terminal, view.Status)
	view.Packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: ci.Timestamp, CaptureLength: len(view.Packet.Data()), Length: len(view.Packet.Data())}
	scope := associationObservationScope(t, observationscope.Facts{NodeID: "physical", ProducerSessionID: "session", CaptureEpoch: "epoch", InterfaceName: "eth0", IPVersion: 4})
	prefix, known := capture.OriginalPacketEncapsulation(original)
	require.True(t, known)
	return capture.PacketInfo{Original: original, Packet: view.Packet, LinkType: view.LinkType, Interface: "eth0", ObservationScope: scope, NativeEncapsulationScope: prefix}
}

func observeTunnelScope(t *testing.T, r *Runtime, path string, source Source, info capture.PacketInfo, hint string) {
	t.Helper()
	switch path {
	case "direct":
		require.NoError(t, r.ObservePacket(source, info))
	case "native":
		envelope := captureadapter.FromPacketInfo(info)
		require.NoError(t, r.ObserveEnvelopes(source, []*pipeline.PacketEnvelope{envelope}))
	case "transported":
		envelope := captureadapter.FromPacketInfo(info)
		raw, err := grpcadapter.ToCapturedPacket(envelope)
		require.NoError(t, err)
		// Transport does not carry local scope/prefix stamps. Only the physical
		// original and typed recipe can recover the checked path here.
		metadata := dnsReassemblyCaptured(info, hint).Metadata
		raw.Metadata = metadata
		require.NoError(t, r.ObserveCaptured(source, []*data.CapturedPacket{raw}))
	default:
		t.Fatalf("unknown ingress %q", path)
	}
}

func TestCheckedTunnelScopeIsolatesTLSReassembly(t *testing.T) {
	for _, kind := range []string{"vxlan", "esp"} {
		for _, path := range []string{"direct", "native", "transported"} {
			for _, same := range []bool{false, true} {
				name := kind + "/" + path + "/different"
				if same {
					name = kind + "/" + path + "/same"
				}
				t.Run(name, func(t *testing.T) {
					r, dispatcher, sink := testRuntime(t, 64)
					t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
					source := Source{NodeID: "node", ProducerSessionID: "producer", CaptureEpoch: "capture", CaptureSource: "logical"}
					at := time.Unix(61000, 0)
					hello, split := testClientHello(), 5
					observeTunnelScope(t, r, path, source, tunnelScopePacket(t, tcpPacket(t, 40000, 443, 1000, true, nil, at), kind, 7), "tls")
					observeTunnelScope(t, r, path, source, tunnelScopePacket(t, tcpPacket(t, 40000, 443, 1001, false, hello[:split], at.Add(time.Millisecond)), kind, 7), "tls")
					id := uint32(8)
					if same {
						id = 7
					}
					observeTunnelScope(t, r, path, source, tunnelScopePacket(t, tcpPacket(t, 40000, 443, 1001+uint32(split), false, hello[split:], at.Add(2*time.Millisecond)), kind, id), "tls")
					r.EOF()
					completed := 0
					for _, event := range parserIdentityEvents(t, dispatcher, sink) {
						if _, ok := event.(events.TLSEvent); ok {
							completed++
						}
					}
					if same {
						require.Equal(t, 1, completed)
					} else {
						require.Zero(t, completed, "a continuation from another physical tunnel cannot complete this TLS record")
					}
				})
			}
		}
	}
}

func TestCheckedTunnelScopeIsolatesNTPAssociation(t *testing.T) {
	// A VXLAN path can carry both inner directions under the same outer tuple.
	// ESP's directed SA endpoints intentionally distinguish those directions;
	// its same-generation continuation control is the TCP test above.
	for _, kind := range []string{"vxlan"} {
		for _, path := range []string{"direct", "native", "transported"} {
			for _, same := range []bool{false, true} {
				name := kind + "/" + path + "/different"
				if same {
					name = kind + "/" + path + "/same"
				}
				t.Run(name, func(t *testing.T) {
					r, dispatcher, sink := testRuntime(t, 64)
					t.Cleanup(func() { r.Close(); require.NoError(t, dispatcher.Close(context.Background())) })
					messages, err := eventfixture.NetworkMessages()
					require.NoError(t, err)
					source := Source{NodeID: "node", ProducerSessionID: "producer", CaptureEpoch: "capture", CaptureSource: "logical"}
					observeTunnelScope(t, r, path, source, tunnelScopePacket(t, messages[3], kind, 7), "ntp")
					id := uint32(8)
					if same {
						id = 7
					}
					observeTunnelScope(t, r, path, source, tunnelScopePacket(t, messages[4], kind, id), "ntp")
					replies := 0
					for _, event := range parserIdentityEvents(t, dispatcher, sink) {
						if reply, ok := event.(events.NTPEvent); ok && reply.Mode == 4 {
							replies++
							if same {
								require.Equal(t, events.AssociationUnique, reply.Association)
							} else {
								require.NotEqual(t, events.AssociationUnique, reply.Association)
								require.Empty(t, reply.AssociationID)
							}
						}
					}
					require.Equal(t, 1, replies)
				})
			}
		}
	}
}
