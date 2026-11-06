package pcap

import (
	"encoding/binary"
	"net"
	"reflect"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestCompileBPFFilterForDevicePortableParity(t *testing.T) {
	for _, device := range []string{"", "lippycat-no-such-interface"} {
		for _, expression := range []string{"udp dst port 5060", "tcp or udp", "udp and ("} {
			expected, expectedErr := CompileBPFFilter(layers.LinkTypeEthernet, 65535, expression)
			got, err := CompileBPFFilterForDevice(device, layers.LinkTypeEthernet, 65535, expression)
			if (err != nil) != (expectedErr != nil) {
				t.Fatalf("device %q expression %q: got error %v, reference %v", device, expression, err, expectedErr)
			}
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("device %q expression %q: compiled instructions differ from ordinary dead compilation", device, expression)
			}
		}
	}
}

func TestCompileBPFFilterForDeviceLookupFailureKeepsUnknownNetmask(t *testing.T) {
	for _, device := range []string{"", "lippycat-no-such-interface"} {
		if _, err := CompileBPFFilterForDevice(device, layers.LinkTypeEthernet, 65535, "ip broadcast"); err == nil {
			t.Fatalf("device %q: unavailable netmask must not become a fabricated broadcast mask", device)
		}
	}
}

func TestCompileBPFFilterForDeviceUsesActualIPv4Netmask(t *testing.T) {
	devices, err := FindAllDevs()
	if err != nil {
		t.Skipf("cannot enumerate device IPv4 contexts: %v", err)
	}
	for _, device := range devices {
		_, mask, lookupErr := pcapLookupnet(device.Name)
		if lookupErr != nil || mask == uint32(pcapNetmaskUnknown) {
			continue
		}
		for _, address := range device.Addresses {
			ip := address.IP.To4()
			ones, bits := address.Netmask.Size()
			if ip == nil || bits != 32 || ones < 1 || ones > 30 {
				continue
			}
			// pcap_lookupnet stores network-order bytes in the native uint32.
			// Select the enumerated address with exactly that network mask.
			if mask != binary.NativeEndian.Uint32(address.Netmask) {
				continue
			}
			instructions, err := CompileBPFFilterForDevice(device.Name, layers.LinkTypeEthernet, 65535, "ip broadcast")
			if err != nil {
				t.Fatalf("compile with actual context of %q: %v", device.Name, err)
			}
			if _, err := CompileBPFFilter(layers.LinkTypeEthernet, 65535, "ip broadcast"); err == nil {
				t.Fatal("ordinary dead compilation unexpectedly supplied a netmask")
			}
			h, err := pcapOpenDead(layers.LinkTypeEthernet, 65535)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			program, err := h.NewBPFInstructionFilter(instructions)
			if err != nil {
				t.Fatal(err)
			}
			network := ip.Mask(address.Netmask)
			broadcast := make(net.IP, 4)
			unicast := make(net.IP, 4)
			for i := range broadcast {
				broadcast[i] = network[i] | ^address.Netmask[i]
				unicast[i] = network[i]
			}
			unicast[3] |= 1
			for _, tc := range []struct {
				destination net.IP
				want        bool
			}{{broadcast, true}, {unicast, false}} {
				frame := gopacket.NewSerializeBuffer()
				err := gopacket.SerializeLayers(frame, gopacket.SerializeOptions{FixLengths: true},
					&layers.Ethernet{SrcMAC: net.HardwareAddr{0, 0, 0, 0, 0, 1}, DstMAC: net.HardwareAddr{0, 0, 0, 0, 0, 2}, EthernetType: layers.EthernetTypeIPv4},
					&layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: tc.destination},
					&layers.UDP{SrcPort: 1234, DstPort: 5060})
				if err != nil {
					t.Fatal(err)
				}
				data := frame.Bytes()
				if got := program.Matches(gopacket.CaptureInfo{CaptureLength: len(data), Length: len(data)}, data); got != tc.want {
					t.Fatalf("device %q mask %s destination %s: broadcast matched %v, want %v", device.Name, address.Netmask, tc.destination, got, tc.want)
				}
			}
			t.Logf("compiled and executed actual IPv4 context for %q without activating capture", device.Name)
			return
		}
	}
	t.Skip("no device exposes a retrievable IPv4 netmask with usable broadcast and unicast addresses")
}

func TestCompileBPFFilterForDeviceRejectsUnrepresentableLinkType(t *testing.T) {
	instructions, err := CompileBPFFilterForDevice("", layers.LinkType(1<<31), 65535, "udp")
	if err == nil {
		t.Fatal("expected invalid native link type to fail before compilation")
	}
	if instructions != nil {
		t.Fatal("failed dead-handle creation returned instructions")
	}
}

func TestNetworkToHostNetmask(t *testing.T) {
	for _, tc := range []struct {
		network [4]byte
		want    uint32
	}{
		{[4]byte{0, 0, 0, 0}, 0x00000000},
		{[4]byte{255, 0, 0, 0}, 0xff000000},
		{[4]byte{255, 255, 0, 0}, 0xffff0000},
		{[4]byte{255, 255, 255, 0}, 0xffffff00},
		{[4]byte{255, 255, 255, 128}, 0xffffff80},
		{[4]byte{255, 255, 255, 255}, 0xffffffff},
	} {
		raw := binary.NativeEndian.Uint32(tc.network[:])
		if got := networkToHostNetmask(raw); got != tc.want {
			t.Errorf("network octets %v: got %#08x, want host-order %#08x", tc.network, got, tc.want)
		}
	}
}
