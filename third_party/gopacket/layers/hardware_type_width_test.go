package layers

import (
	"bytes"
	"encoding/binary"
	"net"
	"reflect"
	"testing"

	"github.com/google/gopacket"
)

func dhcpHardwareWidthFixture(code LinkType) *DHCPv4 {
	return &DHCPv4{
		Operation: DHCPOpRequest, HardwareType: code, HardwareLen: 9,
		HardwareOpts: 3, Xid: 42, ClientIP: net.IPv4(192, 0, 2, 1),
		ClientHWAddr: net.HardwareAddr{0, 1, 2, 3, 4, 5},
	}
}

func arpHardwareWidthFixture(code LinkType) *ARP {
	return &ARP{
		AddrType: code, Protocol: EthernetTypeIPv4, Operation: ARPRequest,
		HwAddressSize: 9, ProtAddressSize: 3,
		SourceHwAddress: []byte{0, 1, 2, 3, 4, 5}, DstHwAddress: []byte{6, 7, 8, 9, 10, 11},
		SourceProtAddress: []byte{192, 0, 2, 1}, DstProtAddress: []byte{192, 0, 2, 2},
	}
}

func TestHardwareTypeWidthRejectsBeforeSerializationMutation(t *testing.T) {
	for _, code := range []uint32{256, 276, 65537, ^uint32(0)} {
		layer := dhcpHardwareWidthFixture(LinkType(code))
		before := dhcpHardwareWidthFixture(LinkType(code))
		buffer := gopacket.NewSerializeBuffer()
		payload, err := buffer.AppendBytes(3)
		if err != nil {
			t.Fatal(err)
		}
		copy(payload, []byte{1, 2, 3})
		if err := layer.SerializeTo(buffer, gopacket.SerializeOptions{FixLengths: true}); err == nil {
			t.Errorf("accepted out-of-range DHCP hardware type %d", code)
		}
		if !reflect.DeepEqual(layer, before) || !bytes.Equal(buffer.Bytes(), []byte{1, 2, 3}) {
			t.Errorf("rejected DHCP hardware type %d changed layer or buffer", code)
		}
	}
	for _, code := range []uint32{65536, 65537, ^uint32(0)} {
		layer := arpHardwareWidthFixture(LinkType(code))
		before := arpHardwareWidthFixture(LinkType(code))
		buffer := gopacket.NewSerializeBuffer()
		payload, err := buffer.AppendBytes(3)
		if err != nil {
			t.Fatal(err)
		}
		copy(payload, []byte{1, 2, 3})
		if err := layer.SerializeTo(buffer, gopacket.SerializeOptions{FixLengths: true}); err == nil {
			t.Errorf("accepted out-of-range ARP hardware type %d", code)
		}
		if !reflect.DeepEqual(layer, before) || !bytes.Equal(buffer.Bytes(), []byte{1, 2, 3}) {
			t.Errorf("rejected ARP hardware type %d changed layer or buffer", code)
		}
	}
}

func TestHardwareTypeWidthLegalBoundariesRoundTrip(t *testing.T) {
	for _, code := range []uint32{0, 1, 255} {
		layer := dhcpHardwareWidthFixture(LinkType(code))
		buffer := gopacket.NewSerializeBuffer()
		if err := layer.SerializeTo(buffer, gopacket.SerializeOptions{FixLengths: true}); err != nil {
			t.Fatal(err)
		}
		if uint32(buffer.Bytes()[1]) != code {
			t.Errorf("DHCP hardware type %d narrowed in serialized header", code)
		}
		var decoded DHCPv4
		if err := decoded.DecodeFromBytes(buffer.Bytes(), gopacket.NilDecodeFeedback); err != nil {
			t.Fatal(err)
		}
		if uint32(decoded.HardwareType) != code || decoded.HardwareLen != 6 || !bytes.Equal(decoded.ClientHWAddr, layer.ClientHWAddr) {
			t.Errorf("DHCP hardware type %d failed round trip", code)
		}
	}
	for _, code := range []uint32{0, 1, 255, 276, 65535} {
		layer := arpHardwareWidthFixture(LinkType(code))
		buffer := gopacket.NewSerializeBuffer()
		if err := layer.SerializeTo(buffer, gopacket.SerializeOptions{FixLengths: true}); err != nil {
			t.Fatal(err)
		}
		if uint32(binary.BigEndian.Uint16(buffer.Bytes()[:2])) != code {
			t.Errorf("ARP hardware type %d narrowed in serialized header", code)
		}
		var decoded ARP
		if err := decoded.DecodeFromBytes(buffer.Bytes(), gopacket.NilDecodeFeedback); err != nil {
			t.Fatal(err)
		}
		if uint32(decoded.AddrType) != code || decoded.HwAddressSize != 6 || decoded.ProtAddressSize != 4 || !bytes.Equal(decoded.SourceHwAddress, layer.SourceHwAddress) || !bytes.Equal(decoded.DstProtAddress, layer.DstProtAddress) {
			t.Errorf("ARP hardware type %d failed round trip", code)
		}
	}
}
