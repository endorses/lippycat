package eventanalysis

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestCookedV2NonIPFramesDoNotBecomeInvalidFlows(t *testing.T) {
	for _, tc := range []struct {
		name     string
		protocol layers.EthernetType
		hardware uint16
		payload  []byte
	}{
		{"unknown EtherType", 0x88b5, 1, []byte("opaque")},
		{"LLDP decoder failure", layers.EthernetTypeLinkLayerDiscovery, 1, []byte{2, 0xff}},
		{"opaque hardware with IP-looking data", layers.EthernetTypeIPv4, 803, []byte{0x45, 0, 0, 20}},
		{"pseudo protocol", 4, 1, []byte{0x45, 0, 0, 20}},
	} {
		for _, local := range []bool{true, false} {
			t.Run(tc.name+"/"+map[bool]string{true: "local", false: "transported"}[local], func(t *testing.T) {
				raw := make([]byte, 20)
				binary.BigEndian.PutUint16(raw[:2], uint16(tc.protocol))
				binary.BigEndian.PutUint16(raw[8:10], tc.hardware)
				raw = append(raw, tc.payload...)
				packet := gopacket.NewPacket(raw, layers.LinkTypeLinuxSLL2, gopacket.Default)
				packet.Metadata().CaptureInfo = gopacket.CaptureInfo{Timestamp: time.Unix(100, 0), CaptureLength: len(raw), Length: len(raw)}
				require.True(t, capturedNonIPFrame(packet))
				r, d, sink := testRuntime(t, 16)
				defer r.Close()
				observeGeneric(t, r, local, capture.PacketInfo{Packet: packet, LinkType: layers.LinkTypeLinuxSLL2})
				observeGeneric(t, r, local, tcpPacket(t, 42000, 42001, 1, true, nil, time.Unix(100, 0)))
				r.EOF()
				require.NoError(t, d.Close(context.Background()))
				require.Zero(t, r.Stats().Invalid)
				require.Len(t, sink.events, 1, "opaque cooked frames must not prevent later IP flow analysis")
			})
		}
	}
	// A supported IP selector with a truncated IP header is still invalid IP,
	// unlike an intentionally opaque hardware/protocol selector.
	raw := make([]byte, 24)
	binary.BigEndian.PutUint16(raw[:2], uint16(layers.EthernetTypeIPv4))
	binary.BigEndian.PutUint16(raw[8:10], 1)
	raw[20] = 0x45
	require.False(t, capturedNonIPFrame(gopacket.NewPacket(raw, layers.LinkTypeLinuxSLL2, gopacket.Default)))
}
