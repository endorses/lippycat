package layers

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"testing"

	"github.com/google/gopacket"
)

func sll2Frame(protocol EthernetType, hardware uint16, addrLen uint8, payload []byte) []byte {
	header := make([]byte, 20)
	binary.BigEndian.PutUint16(header[:2], uint16(protocol))
	binary.BigEndian.PutUint32(header[4:8], 0xf1234567)
	binary.BigEndian.PutUint16(header[8:10], hardware)
	header[10] = byte(LinuxSLLPacketTypeOutgoing)
	header[11] = addrLen
	copy(header[12:20], []byte{0, 1, 2, 3, 4, 5, 6, 7})
	return append(header, payload...)
}

func sll2IPPayload(t *testing.T, ipv6 bool) []byte {
	t.Helper()
	buffer := gopacket.NewSerializeBuffer()
	var network gopacket.SerializableLayer
	if ipv6 {
		network = &IPv6{Version: 6, NextHeader: IPProtocolNoNextHeader, HopLimit: 64,
			SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2")}
	} else {
		network = &IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: IPProtocolUDP,
			SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	}
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		network, gopacket.Payload([]byte{0, 1, 0, 2, 0, 8, 0, 0})); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestLinuxSLL2RegisteredFullWidthAndNetworkDispatch(t *testing.T) {
	if uint32(LinkTypeLinuxSLL2) != 276 || LinkTypeLinuxSLL2.String() != "Linux SLL2" || LinkTypeLinuxSLL2.LayerType() != LayerTypeLinuxSLL2 {
		t.Fatal("missing full-width cooked v2 metadata")
	}
	if len(LinkTypeMetadata) != 256 || LinkType(20).String() != "UnknownLinkType" {
		t.Fatal("sparse registration changed legacy metadata")
	}
	for _, hardware := range []uint16{1, 772, 65534} {
		for _, ipv6 := range []bool{false, true} {
			protocol, networkType := EthernetTypeIPv4, LayerTypeIPv4
			if ipv6 {
				protocol, networkType = EthernetTypeIPv6, LayerTypeIPv6
			}
			frame := sll2Frame(protocol, hardware, 6, sll2IPPayload(t, ipv6))
			for _, decoder := range []gopacket.Decoder{LinkTypeLinuxSLL2, LayerTypeLinuxSLL2} {
				packet := gopacket.NewPacket(frame, decoder, gopacket.Default)
				if packet.ErrorLayer() != nil || packet.Layer(networkType) == nil || packet.LinkLayer() == nil {
					t.Fatalf("hardware=%d ipv6=%v decode=%v layers=%v", hardware, ipv6, packet.ErrorLayer(), packet.Layers())
				}
				link := packet.LinkLayer().(*LinuxSLL2)
				if link.InterfaceIndex != 0xf1234567 || link.PacketType != LinuxSLLPacketTypeOutgoing || link.Reserved != 0 || link.AddrType != hardware || link.EthernetType != protocol || link.AddrLen != 6 {
					t.Fatalf("decoded header lost fields: %+v", link)
				}
				if len(link.LayerContents()) != 20 || !bytes.Equal(link.LayerPayload(), frame[20:]) || !bytes.Equal(link.Addr, frame[12:18]) || link.LinkFlow() != gopacket.NewFlow(EndpointMAC, frame[12:18], nil) {
					t.Fatal("cooked link contents, address or flow changed")
				}
			}
		}
	}
	vlan := append([]byte{0, 42, 0x08, 0x00}, sll2IPPayload(t, false)...)
	packet := gopacket.NewPacket(sll2Frame(EthernetTypeDot1Q, 1, 6, vlan), LinkTypeLinuxSLL2, gopacket.Default)
	if packet.ErrorLayer() != nil || packet.Layer(LayerTypeDot1Q) == nil || packet.Layer(LayerTypeIPv4) == nil {
		t.Fatalf("VLAN payload not decoded: %v", packet)
	}
}

func TestLinuxSLL2UnknownHardwareAndProtocolsRemainOpaque(t *testing.T) {
	for _, tc := range []struct {
		hardware uint16
		protocol EthernetType
	}{{999, EthernetTypeIPv4}, {803, EthernetTypeIPv4}, {280, EthernetTypeIPv4}, {1, 0x0004}, {1, 0x000c}, {1, 0xffff}} {
		payload := sll2IPPayload(t, false)
		packet := gopacket.NewPacket(sll2Frame(tc.protocol, tc.hardware, 0, payload), LinkTypeLinuxSLL2, gopacket.Default)
		if packet.ErrorLayer() != nil || packet.NetworkLayer() != nil || packet.LinkLayer() == nil || !bytes.Equal(packet.ApplicationLayer().Payload(), payload) {
			t.Fatalf("hardware=%d protocol=%x did not remain opaque: %v", tc.hardware, tc.protocol, packet)
		}
	}
}

func TestLinuxSLL2AddressLengthsAndSerialization(t *testing.T) {
	for _, length := range []uint8{0, 6, 8, 9, 20, 255} {
		frame := sll2Frame(EthernetTypeIPv4, 1, length, []byte{4, 5, 6})
		// Address padding is not meaningful and serializers canonicalize it to zero.
		stored := int(length)
		if stored > 8 {
			stored = 8
		}
		for i := 12 + stored; i < 20; i++ {
			frame[i] = 0
		}
		var link LinuxSLL2
		if err := link.DecodeFromBytes(frame, gopacket.NilDecodeFeedback); err != nil {
			t.Fatal(err)
		}
		if link.AddrLen != length || len(link.Addr) != stored || !bytes.Equal(link.Addr, frame[12:12+stored]) {
			t.Fatalf("reported/stored address length %d changed: %+v", length, link)
		}
		for _, fix := range []bool{false, true} {
			buffer := gopacket.NewSerializeBuffer()
			if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: fix}, &link, gopacket.Payload(frame[20:])); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buffer.Bytes(), frame) || link.AddrLen != length {
				t.Fatalf("address length %d fix=%v failed roundtrip: %x", length, fix, buffer.Bytes())
			}
		}
	}
	link := LinuxSLL2{Addr: net.HardwareAddr{1, 2, 3, 4, 5, 6}}
	buffer := gopacket.NewSerializeBuffer()
	if err := link.SerializeTo(buffer, gopacket.SerializeOptions{FixLengths: true}); err != nil || link.AddrLen != 6 || buffer.Bytes()[11] != 6 {
		t.Fatalf("FixLengths did not infer bounded address length: %+v %v", link, err)
	}
}

func TestLinuxSLL2SerializationRejectsBeforeMutation(t *testing.T) {
	for _, link := range []LinuxSLL2{
		{Reserved: 1}, {PacketType: 256}, {Addr: make(net.HardwareAddr, 9)},
		{AddrLen: 20, Addr: make(net.HardwareAddr, 6)},
	} {
		for _, fix := range []bool{false, true} {
			before := link
			buffer := gopacket.NewSerializeBuffer()
			payload, err := buffer.AppendBytes(3)
			if err != nil {
				t.Fatal(err)
			}
			copy(payload, []byte{1, 2, 3})
			if err := link.SerializeTo(buffer, gopacket.SerializeOptions{FixLengths: fix}); err == nil {
				t.Fatalf("accepted invalid cooked v2 header: %+v", link)
			}
			if !reflect.DeepEqual(link, before) || !bytes.Equal(buffer.Bytes(), []byte{1, 2, 3}) {
				t.Fatal("invalid header changed fields or buffer")
			}
		}
	}
	link := LinuxSLL2{AddrLen: 5, Addr: make(net.HardwareAddr, 6)}
	if err := link.SerializeTo(gopacket.NewSerializeBuffer(), gopacket.SerializeOptions{}); err == nil || link.AddrLen != 5 {
		t.Fatal("inconsistent short address accepted without FixLengths")
	}
	failure := errors.New("prepend failed")
	before := link
	if err := link.SerializeTo(failingSLL2Buffer{gopacket.NewSerializeBuffer(), failure}, gopacket.SerializeOptions{FixLengths: true}); err != failure || !reflect.DeepEqual(link, before) {
		t.Fatal("failed buffer changed fixed length or lost error")
	}
}

type failingSLL2Buffer struct {
	gopacket.SerializeBuffer
	err error
}

func (b failingSLL2Buffer) PrependBytes(int) ([]byte, error) { return nil, b.err }

type sllTruncationFeedback bool

func (f *sllTruncationFeedback) SetTruncated() { *f = true }

func TestLinuxSLL2MalformedHeaderAndTruncation(t *testing.T) {
	frame := sll2Frame(EthernetTypeIPv4, 1, 6, nil)
	for length := 0; length < 20; length++ {
		var link LinuxSLL2
		var feedback sllTruncationFeedback
		if err := link.DecodeFromBytes(frame[:length], &feedback); err == nil || !feedback {
			t.Fatalf("length %d not marked truncated", length)
		}
		packet := gopacket.NewPacket(frame[:length], LinkTypeLinuxSLL2, gopacket.Default)
		if packet.ErrorLayer() == nil || !packet.Metadata().Truncated || packet.LinkLayer() != nil {
			t.Fatalf("length %d published malformed link: %v", length, packet)
		}
	}
	frame[3] = 1
	packet := gopacket.NewPacket(frame, LinkTypeLinuxSLL2, gopacket.Default)
	if packet.ErrorLayer() == nil || packet.LinkLayer() != nil || packet.NetworkLayer() != nil || packet.Metadata().Truncated {
		t.Fatal("nonzero reserved field accepted or misclassified")
	}
}

func TestLinuxSLLAddressLengthCannotReadPastStoredAddress(t *testing.T) {
	for _, length := range []uint16{0, 6, 8, 9, 65535} {
		frame := make([]byte, 19)
		binary.BigEndian.PutUint16(frame[4:6], length)
		copy(frame[6:14], []byte{0, 1, 2, 3, 4, 5, 6, 7})
		copy(frame[16:], []byte{100, 101, 102})
		var link LinuxSLL
		if err := link.DecodeFromBytes(frame, gopacket.NilDecodeFeedback); err != nil {
			t.Fatal(err)
		}
		stored := int(length)
		if stored > 8 {
			stored = 8
		}
		if link.AddrLen != length || !bytes.Equal(link.Addr, frame[6:6+stored]) || !bytes.Equal(link.Payload, frame[16:]) {
			t.Fatalf("SLL1 address length %d leaked non-address bytes", length)
		}
	}
	var link LinuxSLL
	var feedback sllTruncationFeedback
	if err := link.DecodeFromBytes(make([]byte, 15), &feedback); err == nil || !feedback {
		t.Fatal("SLL1 short header not marked truncated")
	}
}
