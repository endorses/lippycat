package layers

import (
	"fmt"
	"testing"

	"github.com/google/gopacket"
)

func TestLinkTypeFullWidthUnknownCodes(t *testing.T) {
	for _, code := range []uint32{256, 276, 65535, 65536, ^uint32(0)} {
		link := LinkType(code)
		if uint32(link) != code {
			t.Fatalf("link type narrowed from %d to %d", code, link)
		}
		if name := link.String(); name != "UnknownLinkType" {
			t.Errorf("unknown link %d name = %q", code, name)
		}
		if layer := link.LayerType(); layer != 0 {
			t.Errorf("unknown link %d layer = %v", code, layer)
		}
		err := link.Decode(nil, nil)
		want := fmt.Sprintf("Unable to decode LinkType %d", code)
		if err == nil || err.Error() != want {
			t.Errorf("unknown link %d decode error = %v, want %q", code, err, want)
		}
		packet := gopacket.NewPacket([]byte{1, 2, 3}, link, gopacket.Default)
		if packet.ErrorLayer() == nil || packet.ErrorLayer().Error().Error() != want {
			t.Errorf("unknown link %d packet decode did not retain the full-width error", code)
		}
	}
	if len(LinkTypeMetadata) != 256 || LinkTypeEthernet.String() != "Ethernet" {
		t.Fatal("existing link metadata changed")
	}
}
