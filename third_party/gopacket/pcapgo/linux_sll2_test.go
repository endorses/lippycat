package pcapgo

import (
	"bytes"
	"net"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestLinuxSLL2PCAPAndPCAPNGRoundTripDecode(t *testing.T) {
	frame := gopacket.NewSerializeBuffer()
	link := &layers.LinuxSLL2{EthernetType: layers.EthernetTypeIPv4, InterfaceIndex: 123456,
		AddrType: 1, AddrLen: 6, Addr: net.HardwareAddr{0, 1, 2, 3, 4, 5}}
	if err := gopacket.SerializeLayers(frame, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		link, &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP,
			SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)},
		gopacket.Payload([]byte{0, 1, 0, 2, 0, 8, 0, 0})); err != nil {
		t.Fatal(err)
	}
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(100, 567891), CaptureLength: len(frame.Bytes()), Length: len(frame.Bytes())}
	for _, ng := range []bool{false, true} {
		var output bytes.Buffer
		if ng {
			writer, err := NewNgWriter(&output, layers.LinkTypeLinuxSLL2)
			if err != nil {
				t.Fatal(err)
			}
			if err := writer.WritePacket(ci, frame.Bytes()); err != nil {
				t.Fatal(err)
			}
			if err := writer.Flush(); err != nil {
				t.Fatal(err)
			}
		} else {
			writer := NewWriterNanos(&output)
			if err := writer.WriteFileHeader(262144, layers.LinkTypeLinuxSLL2); err != nil {
				t.Fatal(err)
			}
			if err := writer.WritePacket(ci, frame.Bytes()); err != nil {
				t.Fatal(err)
			}
		}
		var source gopacket.PacketDataSource
		var linkType layers.LinkType
		if ng {
			reader, err := NewNgReader(bytes.NewReader(output.Bytes()), DefaultNgReaderOptions)
			if err != nil {
				t.Fatal(err)
			}
			source, linkType = reader, reader.LinkType()
		} else {
			reader, err := NewReader(bytes.NewReader(output.Bytes()))
			if err != nil {
				t.Fatal(err)
			}
			source, linkType = reader, reader.LinkType()
		}
		packet, err := gopacket.NewPacketSource(source, linkType).NextPacket()
		if err != nil {
			t.Fatal(err)
		}
		if linkType != layers.LinkTypeLinuxSLL2 || packet.ErrorLayer() != nil || packet.NetworkLayer() == nil || packet.LinkLayer() == nil {
			t.Fatalf("pcapng=%v lost full-width cooked decoding: %v", ng, packet)
		}
		decoded := packet.LinkLayer().(*layers.LinuxSLL2)
		if decoded.InterfaceIndex != link.InterfaceIndex || !bytes.Equal(decoded.Addr, link.Addr) || !bytes.Equal(packet.Data(), frame.Bytes()) || !packet.Metadata().Timestamp.Equal(ci.Timestamp) {
			t.Fatalf("pcapng=%v changed data/header/metadata", ng)
		}
	}
}
