//go:build tui || all

package components

import (
	"encoding/binary"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestCookedV2DetailsShowHeaderAndDecodedNetwork(t *testing.T) {
	raw := make([]byte, 40)
	binary.BigEndian.PutUint16(raw[:2], uint16(layers.EthernetTypeIPv4))
	binary.BigEndian.PutUint32(raw[4:8], 123456)
	binary.BigEndian.PutUint16(raw[8:10], 1)
	raw[11], raw[12], raw[17] = 6, 2, 1
	copy(raw[20:], []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 59, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2})
	before := append([]byte(nil), raw...)
	panel := NewDetailsPanel()
	panel.SetPacket(&PacketDisplay{RawData: raw, LinkType: layers.LinkTypeLinuxSLL2})
	rendered := ansi.Strip(panel.renderLayerSummary(160))
	require.Contains(t, rendered, "LinuxSLL2")
	require.Contains(t, rendered, "IfIndex=123456")
	require.Contains(t, rendered, "02:00:00:00:00:01")
	require.Contains(t, rendered, "IPv4")
	require.Contains(t, rendered, "192.0.2.1")
	require.Equal(t, before, raw)

	binary.BigEndian.PutUint16(raw[8:10], 803)
	rendered = ansi.Strip(panel.renderLayerSummary(160))
	require.Contains(t, rendered, "LinuxSLL2")
	require.NotContains(t, rendered, "192.0.2.1", "opaque hardware must not acquire an IP layer from its payload")
	for _, size := range []int{0, 1, 19} {
		panel.SetPacket(&PacketDisplay{RawData: raw[:size], LinkType: layers.LinkTypeLinuxSLL2})
		require.NotPanics(t, func() { panel.renderLayerSummary(160) })
	}
}
