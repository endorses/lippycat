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
	"github.com/google/gopacket/pcap"
	"github.com/stretchr/testify/require"
)

type constrainedCaptureBPF struct{ ipAttributionBPF }

func (*constrainedCaptureBPF) SupportsRADIUS() bool { return true }

func compositionPacket(t *testing.T, source, destination string, port uint16, payload string) gopacket.Packet {
	t.Helper()
	ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{0, 1, 2, 3, 4, 5}, DstMAC: net.HardwareAddr{6, 7, 8, 9, 10, 11}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.ParseIP(source), DstIP: net.ParseIP(destination)}
	udp := &layers.UDP{SrcPort: 40000, DstPort: layers.UDPPort(port)}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, ethernet, ip, udp, gopacket.Payload(payload)))
	packet := gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
	packet.Metadata().CaptureLength = len(buf.Bytes())
	packet.Metadata().Length = len(buf.Bytes())
	return packet
}

func TestTapExplicitCaptureGatesRemainIndependentOfMixedSelection(t *testing.T) {
	app, err := hunter.NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(app.Close)
	require.NoError(t, app.SetSourceID("tap-local"))
	target := localfilter.NewLocalTarget(localfilter.LocalTargetConfig{SourceID: "tap-local", BaseBPF: "udp and src host 192.0.2.1"})
	kernel := &constrainedCaptureBPF{}
	target.SetBPFUpdater(kernel)
	target.SetApplicationFilter(app)
	_, err = target.ApplyFilterBatch([]*management.Filter{
		{Id: "remote-a", Type: management.FilterType_FILTER_BPF, Pattern: "port 5060", Enabled: true},
		{Id: "remote-b", Type: management.FilterType_FILTER_BPF, Pattern: "port 5061", Enabled: true},
		{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.99", Enabled: true},
		{Id: "sip", Type: management.FilterType_FILTER_SIP_USER, Pattern: "alice", Enabled: true},
		{Id: "radius", Type: management.FilterType_FILTER_RADIUS_USERNAME, Pattern: "alice", Enabled: true, Revision: 1},
	})
	require.NoError(t, err)
	predicate, err := pcap.NewBPF(layers.LinkTypeEthernet, 65535, kernel.last)
	require.NoError(t, err)
	sip := "INVITE sip:bob@example.test SIP/2.0\r\nVia: SIP/2.0/UDP example.test;branch=z9hG4bK-test\r\nFrom: <sip:alice@example.test>;tag=a\r\nTo: <sip:bob@example.test>\r\nCall-ID: composition\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
	for _, tc := range []struct {
		name, src, dst string
		port           uint16
		payload        string
		capture        bool
		ids            []string
	}{
		{"first_remote_branch", "192.0.2.1", "198.51.100.2", 5060, sip, true, []string{"sip"}},
		{"second_branch_outside_ip_hint", "192.0.2.1", "198.51.100.2", 5061, sip, true, []string{"sip"}},
		{"direct_ip_within_remote_gate", "192.0.2.1", "192.0.2.99", 5060, "ordinary", true, []string{"ip"}},
		{"ip_cannot_bypass_remote", "192.0.2.1", "192.0.2.99", 9999, "ordinary", false, []string{"ip"}},
		{"ip_cannot_bypass_local", "192.0.2.2", "192.0.2.99", 5060, "ordinary", false, []string{"ip"}},
		{"radius_cannot_widen_remote", "192.0.2.1", "198.51.100.2", 1812, "ordinary", false, nil},
		{"capture_does_not_grant_identity", "192.0.2.1", "198.51.100.2", 5060, "ordinary", true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet := compositionPacket(t, tc.src, tc.dst, tc.port, tc.payload)
			require.Equal(t, tc.capture, predicate.Matches(packet.Metadata().CaptureInfo, packet.Data()))
			selected, ids := app.MatchPacketWithIDs(packet)
			require.Equal(t, len(tc.ids) > 0, selected)
			require.ElementsMatch(t, tc.ids, ids, "capture filter IDs must never appear as identity evidence")
		})
	}
}

func TestTapIPOnlyCaptureHintCannotBypassExplicitRemoteBPF(t *testing.T) {
	app, err := hunter.NewApplicationFilter(nil)
	require.NoError(t, err)
	t.Cleanup(app.Close)
	target := localfilter.NewLocalTarget(localfilter.LocalTargetConfig{BaseBPF: "udp"})
	kernel := &ipAttributionBPF{}
	target.SetBPFUpdater(kernel)
	target.SetApplicationFilter(app)
	_, err = target.ApplyFilterBatch([]*management.Filter{
		{Id: "explicit", Type: management.FilterType_FILTER_BPF, Pattern: "port 5060", Enabled: true},
		{Id: "ip", Type: management.FilterType_FILTER_IP_ADDRESS, Pattern: "192.0.2.99", Enabled: true},
	})
	require.NoError(t, err)
	predicate, err := pcap.NewBPF(layers.LinkTypeEthernet, 65535, kernel.last)
	require.NoError(t, err)
	for _, port := range []uint16{5060, 9999} {
		packet := compositionPacket(t, "192.0.2.1", "192.0.2.99", port, "ordinary")
		selected, ids := app.MatchPacketWithIDs(packet)
		require.True(t, selected)
		require.Equal(t, []string{"ip"}, ids)
		require.Equal(t, port == 5060, predicate.Matches(packet.Metadata().CaptureInfo, packet.Data()))
	}
}
