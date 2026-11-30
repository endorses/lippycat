//go:build all

package processor

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	"github.com/endorses/lippycat/internal/pkg/packetview"
	"github.com/endorses/lippycat/internal/pkg/processor/source"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestFiniteTapWritesOriginalVXLANFrameSelectedByInnerFragment(t *testing.T) {
	for _, depth := range []int{1, 2} {
		t.Run(fmt.Sprintf("depth-%d", depth), func(t *testing.T) { checkTapOriginalFragment(t, depth) })
	}
}

func checkTapOriginalFragment(t *testing.T, depth int) {
	t.Helper()
	// A noninitial, final fragment is independently observable even without
	// its first fragment. The physical outer IP does not match the predicate.
	eth := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	innerIP := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Id: 42, FragOffset: 2, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(192, 0, 2, 2)}
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	inner := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(inner, opts, eth, innerIP, gopacket.Payload("fragment")))
	outerIP := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(198, 51, 100, 1), DstIP: net.IPv4(198, 51, 100, 2)}
	udp := &layers.UDP{SrcPort: 20000, DstPort: 4789}
	require.NoError(t, udp.SetNetworkLayerForChecksum(outerIP))
	raw := inner.Bytes()
	for i := range depth {
		outer := gopacket.NewSerializeBuffer()
		require.NoError(t, gopacket.SerializeLayers(outer, opts, eth, outerIP, udp, &layers.VXLAN{ValidIDFlag: true, VNI: uint32(42 + i)}, gopacket.Payload(raw)))
		raw = outer.Bytes()
	}
	dir := t.TempDir()
	input, output := filepath.Join(dir, "input.pcap"), filepath.Join(dir, "output.pcap")
	writeTestPCAP(t, input, raw)
	p, err := newTestProcessor(t, Config{ProcessorID: "fragment-tap", ListenAddr: "127.0.0.1:0", WriteFile: output})
	require.NoError(t, err)
	local := source.NewLocalSource(source.LocalSourceConfig{ProcessorID: "fragment-tap", OfflineFiles: []string{input}, BufferSize: 8, BatchSize: 1, BatchBuffer: 2})
	filter, err := hunter.NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	require.NoError(t, filter.SetSourceID(local.SourceID()))
	require.NoError(t, filter.UpdateFiltersChecked([]*management.Filter{{Id: "inner", Type: management.FilterType_FILTER_IP_ADDRESS, Enabled: true, Pattern: "192.0.2.1"}}))
	require.False(t, filter.MatchPacket(packetview.DecodeOuter(raw, layers.LinkTypeEthernet).Packet))
	require.True(t, filter.MatchPacket(packetview.DecodeOuter(inner.Bytes(), layers.LinkTypeEthernet).Packet))
	local.SetApplicationFilter(filter)
	p.SetPacketSource(local)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, p.Start(ctx))
	require.NoError(t, ctx.Err())
	require.EqualValues(t, 1, local.Stats().PacketsCaptured)
	require.EqualValues(t, 1, p.GetStats().TotalPacketsReceived)
	require.Equal(t, [][]byte{raw}, readDiagnosticPCAP(t, output))
}
