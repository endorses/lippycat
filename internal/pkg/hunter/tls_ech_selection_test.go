//go:build hunter || all

package hunter

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func selectorECHHello(outer string) []byte {
	var extensions []byte
	extension := func(kind uint16, body []byte) {
		extensions = binary.BigEndian.AppendUint16(extensions, kind)
		extensions = binary.BigEndian.AppendUint16(extensions, uint16(len(body)))
		extensions = append(extensions, body...)
	}
	sni := func(name string) []byte {
		body := binary.BigEndian.AppendUint16(nil, uint16(3+len(name)))
		body = append(body, 0)
		body = binary.BigEndian.AppendUint16(body, uint16(len(name)))
		return append(body, name...)
	}
	if outer != "" {
		extension(0, sni(outer))
	}
	opaque := sni("hidden.private.test")
	body := []byte{0, 0, 1, 0, 1, 7, 0, 0}
	body = binary.BigEndian.AppendUint16(body, uint16(len(opaque)))
	body = append(body, opaque...)
	extension(65037, body)
	return selectorClientHello(extensions)
}
func TestECHPacketAndEventSelectionOnlyObserveOuterNames(t *testing.T) {
	for _, tc := range []struct {
		name, outer, pattern string
		want                 bool
	}{
		{"outer positive", "cover.public.test", "cover.public.test", true},
		{"inner unavailable", "cover.public.test", "hidden.private.test", false},
		{"inner wildcard unavailable", "cover.public.test", "*.private.test", false},
		{"no outer remains unavailable", "", "*", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := eventCaptureAdmissionHunter(t)
			h.packetProcessor = nil
			af, err := NewApplicationFilter(nil)
			require.NoError(t, err)
			h.applicationFilter = af
			t.Cleanup(af.Close)
			require.NoError(t, af.UpdateFiltersChecked([]*management.Filter{{Id: "ech-name", Enabled: true, Type: management.FilterType_FILTER_TLS_SNI, Pattern: tc.pattern}}))
			packet := selectorTLSPacket(t, selectorECHHello(tc.outer))
			packet.Metadata().Timestamp = time.Unix(100, 0)
			matched, ids := af.MatchPacketWithIDs(packet)
			require.Equal(t, tc.want, matched)
			if tc.want {
				require.Equal(t, []string{"ech-name"}, ids)
			} else {
				require.Empty(t, ids)
			}
			info := eventFixtureInActiveCapture(t, h, capture.PacketInfo{Packet: packet, Interface: "fixture", LinkType: layers.LinkTypeRaw})
			h.analyzeEventPacket(info)
			want := uint64(0)
			if tc.want {
				want = 1
			}
			require.Equal(t, want, h.eventRuntime.Stats().Observed, "event admission must share packet selector availability")
			if tc.want {
				require.Equal(t, uint64(1), h.eventRuntime.Stats().TLSClientHelloCount)
				require.Equal(t, uint64(1), h.eventRuntime.Stats().TLSECHOfferedCount)
			}
		})
	}
}
