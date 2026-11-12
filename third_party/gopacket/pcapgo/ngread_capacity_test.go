package pcapgo

import (
	"bytes"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"testing"
)

func TestNgReaderConfiguredInterfaceCapacityAndSectionRetirement(t *testing.T) {
	var buffer bytes.Buffer
	for section := 0; section < 2; section++ {
		intf := NgInterface{LinkType: layers.LinkTypeEthernet, SnapLength: 65535, Name: "current"}
		if section == 0 {
			intf.Name = "retired"
		}
		w, err := NewNgWriterInterface(&buffer, intf, DefaultNgWriterOptions)
		if err != nil {
			t.Fatal(err)
		}
		if section == 0 {
			if _, err = w.AddInterface(NgInterface{LinkType: layers.LinkTypeEthernet, SnapLength: 65535, Name: "old unused slot"}); err != nil {
				t.Fatal(err)
			}
		}
		if err = w.WritePacket(gopacket.CaptureInfo{CaptureLength: 1, Length: 1}, []byte{1}); err != nil {
			t.Fatal(err)
		}
		if err = w.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	r, err := NewNgReader(&buffer, NgReaderOptions{WantMixedLinkType: true, InterfaceCapacity: 3})
	if err != nil {
		t.Fatal(err)
	}
	if cap(r.ifaces) != 3 {
		t.Fatalf("interface capacity=%d", cap(r.ifaces))
	}
	if _, _, err = r.ReadPacketData(); err != nil {
		t.Fatal(err)
	}
	if len(r.ifaces) != 2 {
		t.Fatalf("first interfaces=%d", len(r.ifaces))
	}
	if _, _, err = r.ReadPacketData(); err != nil {
		t.Fatal(err)
	}
	if len(r.ifaces) != 1 || cap(r.ifaces) != 3 {
		t.Fatalf("second interfaces len=%d cap=%d", len(r.ifaces), cap(r.ifaces))
	}
	if retained := r.ifaces[:cap(r.ifaces)][1].Name; retained != "" {
		t.Fatalf("retired option string still retained: %q", retained)
	}
	if r.ifaces[0].Name != "current" {
		t.Fatal("current interface lost")
	}
}

func TestNgReaderRejectsNegativeInterfaceCapacity(t *testing.T) {
	for _, capacity := range []int{-1, int(^uint(0) >> 1)} {
		if _, err := NewNgReader(bytes.NewReader(nil), NgReaderOptions{InterfaceCapacity: capacity}); err == nil {
			t.Fatal("invalid capacity accepted")
		}
	}
}
