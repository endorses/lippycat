//go:build hunter || tap || all

package filtering_test

import (
	"net"
	"testing"

	"github.com/endorses/lippycat/api/gen/management"
	"github.com/endorses/lippycat/internal/pkg/hunter"
	localfilter "github.com/endorses/lippycat/internal/pkg/processor/filtering"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

type ipAttributionBPF struct{ last string }

func (b *ipAttributionBPF) SetBPFFilter(filter string) error { b.last = filter; return nil }

func TestIPOnlyLocalPolicyRetainsApplicationIDsAndLifetime(t *testing.T) {
	app, err := hunter.NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(app.Close)
	require.NoError(t, app.SetSourceID("tap-local"))
	target := localfilter.NewLocalTarget(localfilter.LocalTargetConfig{SourceID: "tap-local"})
	bpf := &ipAttributionBPF{}
	target.SetBPFUpdater(bpf)
	target.SetApplicationFilter(app)
	filter := &management.Filter{Id: "direct-ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.1", Enabled: true, TargetHunters: []string{"tap-local"}}
	_, err = target.ApplyFilter(filter)
	require.NoError(t, err)
	require.Equal(t, "host 192.0.2.1", bpf.last)
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("198.51.100.1")}
	udp := &layers.UDP{SrcPort: 5000, DstPort: 5001}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ip, udp, gopacket.Payload("ordinary UDP")))
	packet := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
	matched, ids, proof := app.MatchPacketWithSelectionProof(packet)
	require.True(t, matched, "an IP-only policy is explicit selection authority under default deny")
	require.Equal(t, []string{"direct-ip"}, ids)
	current, currentIDs := app.CurrentSelection(proof)
	require.True(t, current)
	require.Equal(t, ids, currentIDs)
	filter.TargetHunters = []string{"another-tap-local"}
	_, err = target.ApplyFilter(filter)
	require.NoError(t, err)
	matched, ids = app.MatchPacketWithIDs(packet)
	require.False(t, matched)
	require.Empty(t, ids)
	current, _ = app.CurrentSelection(proof)
	require.False(t, current, "retargeting must withdraw retained direct selection")
	require.Zero(t, target.FilterCount())
	require.Empty(t, target.GetActiveFilters())
}
