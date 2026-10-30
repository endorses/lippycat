package pcap

import (
	"testing"

	"github.com/google/gopacket/layers"
)

func TestNativeLinkTypeRejectsNarrowingBeforeHandleUse(t *testing.T) {
	for _, code := range []uint32{2147483648, ^uint32(0)} {
		link := layers.LinkType(code)
		if handle, err := pcapOpenDead(link, 65535); err == nil || handle != nil {
			if handle != nil {
				handle.Close()
			}
			t.Fatalf("accepted out-of-range native DLT %d", code)
		}
		// A nil native handle is deliberate: range validation must precede the
		// native call, including DLL loading on Windows.
		if err := (&Handle{}).SetLinkType(link); err == nil {
			t.Fatalf("accepted out-of-range SetLinkType %d", code)
		}
	}
	for _, code := range []uint32{256, 276, 65535, 65536, 2147483647} {
		if err := validateNativeLinkType(layers.LinkType(code)); err != nil {
			t.Errorf("representable native DLT %d: %v", code, err)
		}
	}
}
