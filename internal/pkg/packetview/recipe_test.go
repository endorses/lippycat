package packetview

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func testTCP(payload []byte) []byte {
	raw := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(raw[:2], 12345)
	binary.BigEndian.PutUint16(raw[2:4], 80)
	raw[12] = 5 << 4
	copy(raw[20:], payload)
	return raw
}
func testEthernet(t *testing.T, protocol layers.IPProtocol, payload []byte) []byte {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{1, 2, 3, 4, 5, 6}, DstMAC: net.HardwareAddr{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv6}
	ip := &layers.IPv6{Version: 6, NextHeader: protocol, HopLimit: 64, SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
	out := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(out, gopacket.SerializeOptions{FixLengths: true}, eth, ip, gopacket.Payload(payload)))
	return out.Bytes()
}
func testESP(t *testing.T, protocol layers.IPProtocol, inner []byte) []byte {
	t.Helper()
	payload := make([]byte, 8)
	binary.BigEndian.PutUint32(payload[:4], 42)
	payload = append(payload, inner...)
	payload = append(payload, 0, byte(protocol))
	payload = append(payload, make([]byte, 12)...)
	return testEthernet(t, layers.IPProtocolESP, payload)
}
func testVXLANTransport(inner []byte) []byte {
	raw := make([]byte, 16+len(inner))
	binary.BigEndian.PutUint16(raw[:2], 40000)
	binary.BigEndian.PutUint16(raw[2:4], 4789)
	binary.BigEndian.PutUint16(raw[4:6], uint16(len(raw)))
	raw[8] = 8
	raw[14] = 7
	copy(raw[16:], inner)
	return raw
}
func testVXLAN(t *testing.T, inner []byte) []byte {
	return testEthernet(t, layers.IPProtocolUDP, testVXLANTransport(inner))
}

func TestRecipeReplaysBothNestedOrders(t *testing.T) {
	tcp := testTCP([]byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"))
	terminal := testEthernet(t, layers.IPProtocolTCP, tcp)
	esp := testESP(t, layers.IPProtocolTCP, tcp)
	for _, tc := range []struct {
		name     string
		original []byte
		recipe   Recipe
	}{
		{"vxlan-esp", testVXLAN(t, esp), Recipe{Version: Version, Steps: []Step{{Kind: VXLAN}, {Kind: ESPNULL, Protocol: 6, InnerLength: uint32(len(tcp))}}}},
		{"esp-vxlan", testESP(t, layers.IPProtocolUDP, testVXLANTransport(terminal)), Recipe{Version: Version, Steps: []Step{{Kind: ESPNULL, Protocol: 17, InnerLength: uint32(len(testVXLANTransport(terminal)))}, {Kind: VXLAN}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := bytes.Clone(tc.original)
			view, err := Apply(tc.original, layers.LinkTypeEthernet, tc.recipe)
			require.NoError(t, err)
			require.Equal(t, Terminal, view.Status)
			require.Equal(t, Terminal, StatusOf(view.Packet))
			require.Equal(t, layers.LinkTypeEthernet, view.LinkType)
			require.Equal(t, terminal, view.Packet.Data())
			require.Equal(t, tcp[20:], view.Packet.TransportLayer().LayerPayload())
			require.Equal(t, original, tc.original)
			if tc.name == "esp-vxlan" {
				require.Equal(t, len(view.Packet.Data()), cap(view.Packet.Data()), "derived extraction releases its rewritten outer allocation")
			}
		})
	}
}

func TestDecoderStopsBeforeNestedFramesAndDepthExhaustion(t *testing.T) {
	raw := testEthernet(t, layers.IPProtocolTCP, testTCP([]byte("GET / HTTP/1.1\r\n\r\n")))
	for i := 0; i < MaxSteps+2; i++ {
		raw = testVXLAN(t, raw)
	}
	outer := DecodeOuter(raw, layers.LinkTypeEthernet)
	require.Equal(t, Opaque, outer.Status)
	require.Nil(t, outer.Packet.Layer(layers.LayerTypeTCP))
	require.Len(t, outer.Packet.Layers(), 5, "only Ethernet/IPv6/UDP/VXLAN/payload may decode")
	recipe := Recipe{Version: Version, Steps: make([]Step, MaxSteps)}
	for i := range recipe.Steps {
		recipe.Steps[i].Kind = VXLAN
	}
	view, err := Apply(raw, layers.LinkTypeEthernet, recipe)
	require.NoError(t, err)
	require.Equal(t, DepthExceeded, view.Status)
	require.Equal(t, DepthExceeded, StatusOf(view.Packet))
	require.Nil(t, view.Packet.TransportLayer())
	require.Nil(t, view.Packet.ApplicationLayer())
	require.Nil(t, view.Packet.Layer(layers.LayerTypeTCP))
	require.Nil(t, view.Packet.Layer(layers.LayerTypeUDP))
	require.NotNil(t, view.Packet.NetworkLayer(), "validated outer IP remains available for independent selection")
}

func TestOpaqueAndMalformedViewsCannotExposeInnerSemanticLayers(t *testing.T) {
	terminal := testEthernet(t, layers.IPProtocolTCP, testTCP([]byte("GET / HTTP/1.1\r\n\r\n")))
	raw := testVXLAN(t, terminal)
	malformed := bytes.Clone(raw)
	malformed[14+40+8] = 0
	for _, candidate := range [][]byte{raw, malformed, raw[:14+40+9]} {
		view, err := Apply(candidate, layers.LinkTypeEthernet, Recipe{Version: Version})
		require.NoError(t, err)
		require.Equal(t, Opaque, view.Status)
		require.Nil(t, view.Packet.TransportLayer())
		require.Nil(t, view.Packet.ApplicationLayer())
		require.Nil(t, view.Packet.Layer(layers.LayerTypeTCP))
		require.Nil(t, view.Packet.LayerClass(layers.LayerTypeTCP))
	}
	_, err := Apply(malformed, layers.LinkTypeEthernet, Recipe{Version: Version, Steps: []Step{{Kind: VXLAN}}})
	require.Error(t, err)
	_, err = Apply(terminal, layers.LinkTypeEthernet, Recipe{Version: Version, Steps: []Step{{Kind: VXLAN}}})
	require.Error(t, err, "a recipe cannot invent an envelope around unrelated bytes")
}

func TestRecipeRejectsUnsupportedOperationsAndLengths(t *testing.T) {
	tcp := testTCP([]byte("GET / HTTP/1.1\r\n\r\n"))
	raw := testESP(t, layers.IPProtocolTCP, tcp)
	for _, recipe := range []Recipe{
		{}, {Version: 2}, {Version: Version, Steps: []Step{{Kind: 99}}}, {Version: Version, Steps: []Step{{Kind: VXLAN, InnerLength: 1}}}, {Version: Version, Steps: []Step{{Kind: ESPNULL, Protocol: 1, InnerLength: 20}}}, {Version: Version, Steps: []Step{{Kind: ESPNULL, Protocol: 6, InnerLength: ^uint32(0)}}}, {Version: Version, Steps: []Step{{Kind: ESPNULL, Protocol: 6, InnerLength: 10}}},
	} {
		_, err := Apply(raw, layers.LinkTypeEthernet, recipe)
		require.Error(t, err)
	}
}

func TestOriginalRecordOwnsBytesRecipeAndPhysicalMetadata(t *testing.T) {
	tcp := testTCP([]byte("GET / HTTP/1.1\r\n\r\n"))
	raw := testESP(t, layers.IPProtocolTCP, tcp)
	expected := bytes.Clone(raw)
	recipe := Recipe{Version: Version, Steps: []Step{{Kind: ESPNULL, Protocol: 6, InnerLength: uint32(len(tcp))}}}
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(123, 456), CaptureLength: len(raw), Length: len(raw) + 17, InterfaceIndex: 99, AncillaryData: []any{new(int)}}
	record, err := NewOriginalRecord(raw, layers.LinkTypeEthernet, ci, recipe)
	require.NoError(t, err)
	raw[0]++
	recipe.Steps[0].Protocol = 17
	require.Equal(t, expected, record.Data())
	require.Nil(t, record.CaptureInfo().AncillaryData)
	require.Equal(t, ci.Timestamp, record.CaptureInfo().Timestamp)
	require.Equal(t, ci.Length, record.CaptureInfo().Length)
	require.Equal(t, ci.InterfaceIndex, record.CaptureInfo().InterfaceIndex)
	detached := record.Recipe()
	detached.Steps[0].Protocol = 17
	require.Equal(t, uint8(6), record.Recipe().Steps[0].Protocol)
	cloned, err := CloneOriginalRecord(record)
	require.NoError(t, err)
	require.Equal(t, record.Data(), cloned.Data())
	require.NotSame(t, &record.Data()[0], &cloned.Data()[0])
	retained, valid := record.RetainedPayloadBytes(record.Data()[14:])
	require.True(t, valid)
	require.EqualValues(t, len(record.Data()), retained)
	replay, err := Apply(record.Data(), record.LinkType(), record.Recipe())
	require.NoError(t, err)
	retained, valid = record.RetainedPayloadBytes(replay.Packet.Data())
	require.True(t, valid)
	require.EqualValues(t, len(record.Data())+len(replay.Packet.Data()), retained)
	_, err = NewOriginalRecord(record.Data(), record.LinkType(), gopacket.CaptureInfo{CaptureLength: 1, Length: 1}, record.Recipe())
	require.Error(t, err)
}

type testMetadataWrapper struct {
	gopacket.Packet
	metadata gopacket.PacketMetadata
}

func (p *testMetadataWrapper) Metadata() *gopacket.PacketMetadata { return &p.metadata }

func TestOpaqueStatusSurvivesMetadataWrappersWithoutReadMutation(t *testing.T) {
	raw := testVXLAN(t, testEthernet(t, layers.IPProtocolTCP, testTCP([]byte("GET / HTTP/1.1\r\n\r\n"))))
	view := Decode(raw, layers.LinkTypeEthernet)
	require.Equal(t, Opaque, view.Status)
	wrapper := &testMetadataWrapper{Packet: view.Packet, metadata: *view.Packet.Metadata()}
	before := append([]any(nil), view.Packet.Metadata().AncillaryData...)
	for i := 0; i < 100; i++ {
		require.Equal(t, Opaque, StatusOf(wrapper))
		require.Equal(t, before, view.Packet.Metadata().AncillaryData)
	}
	require.Nil(t, wrapper.TransportLayer())
	require.Nil(t, wrapper.Layer(layers.LayerTypeTCP))
	require.NotNil(t, wrapper.NetworkLayer())
}

func TestTransportDecodeLeavesApplicationReservationToItsOwner(t *testing.T) {
	udp := make([]byte, 8+12)
	binary.BigEndian.PutUint16(udp[:2], 53000)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	packet := Decode(testEthernet(t, layers.IPProtocolUDP, udp), layers.LinkTypeEthernet).Packet
	require.NotNil(t, packet.TransportLayer())
	require.Nil(t, packet.Layer(layers.LayerTypeDNS))
	require.IsType(t, &gopacket.Payload{}, packet.ApplicationLayer(), "the DNS owner has not reserved decoder state yet")
}

func TestUnsupportedEthernetEnvelopeCannotExposeInnerIP(t *testing.T) {
	inner := testEthernet(t, layers.IPProtocolTCP, testTCP([]byte("GET / HTTP/1.1\r\n\r\n")))
	raw := bytes.Clone(inner[:14])
	binary.BigEndian.PutUint16(raw[12:14], uint16(layers.EthernetTypePPPoESession))
	payload := []byte{0x11, 0, 0, 1, 0, 0, 0, 0x57}
	binary.BigEndian.PutUint16(payload[4:6], uint16(2+len(inner)-14))
	raw = append(raw, payload...)
	raw = append(raw, inner[14:]...)
	view := Decode(raw, layers.LinkTypeEthernet)
	require.Equal(t, Opaque, view.Status)
	require.Nil(t, view.Packet.TransportLayer())
	require.Nil(t, view.Packet.Layer(layers.LayerTypeIPv6))
	require.Nil(t, view.Packet.NetworkLayer())
}

func TestUnsupportedIPTunnelKeepsOnlyOuterNetwork(t *testing.T) {
	for _, protocol := range []layers.IPProtocol{layers.IPProtocolIPv4, layers.IPProtocolIPv6, layers.IPProtocolGRE} {
		for _, payload := range [][]byte{{1}, testEthernet(t, layers.IPProtocolTCP, testTCP([]byte("GET / HTTP/1.1\r\n\r\n")))[14:]} {
			raw := testEthernet(t, protocol, payload)
			view := Decode(raw, layers.LinkTypeEthernet)
			require.Equal(t, Opaque, view.Status)
			require.Nil(t, view.Packet.TransportLayer())
			require.Nil(t, view.Packet.ApplicationLayer())
			outer := view.Packet.NetworkLayer().(*layers.IPv6)
			require.Equal(t, "2001:db8::1", outer.SrcIP.String())
			require.Equal(t, protocol, outer.NextHeader)
			require.Len(t, view.Packet.Layers(), 2)
		}
	}
}

func TestExplicitRawIPLinkTypesPreserveOuterNetwork(t *testing.T) {
	for _, protocol := range []layers.IPProtocol{layers.IPProtocolTCP, layers.IPProtocolIPv6} {
		ipv4 := &layers.IPv4{Version: 4, TTL: 64, Protocol: protocol, SrcIP: net.IPv4(192, 0, 2, 10), DstIP: net.IPv4(198, 51, 100, 20)}
		out := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(out, gopacket.SerializeOptions{FixLengths: true}, ipv4, gopacket.Payload(testTCP([]byte("GET / HTTP/1.1\r\n\r\n")))))
		view := Decode(out.Bytes(), layers.LinkTypeIPv4)
		require.Equal(t, "192.0.2.10", view.Packet.NetworkLayer().(*layers.IPv4).SrcIP.String())
		if protocol == layers.IPProtocolTCP {
			require.Equal(t, Terminal, view.Status)
			require.NotNil(t, view.Packet.TransportLayer())
		} else {
			require.Equal(t, Opaque, view.Status)
			require.Nil(t, view.Packet.TransportLayer())
		}
	}

	view := Decode(testEthernet(t, layers.IPProtocolTCP, testTCP(nil))[14:], layers.LinkTypeIPv6)
	require.Equal(t, Terminal, view.Status)
	require.Equal(t, "2001:db8::1", view.Packet.NetworkLayer().(*layers.IPv6).SrcIP.String())
}
